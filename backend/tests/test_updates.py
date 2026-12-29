"""Looking for newer frameworks, rules and scanners. Nothing here uses the network."""
import json
import re
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.core.config import settings
from app.services import updates
from app.services.external_scanners import SCANNERS
from app.services.frameworks import CURRENT, FRAMEWORKS
from clarix_cli.cli import main

PAGES = {
    "top10.owasp.org": "<p>Redirecting to OWASP Top 10:2025.</p>",
    "genai.owasp.org": "<a>LLM Top 10 for 2026</a><a>AGENTIC TOP 10 <b>2026</b></a><a>LLM Top 10 for 2025</a>",
    "pcisecuritystandards.org": "PCI DSS v4.0.1, PCI DSS Summary of Changes v4.0 to v4.0.1",
    "cisecurity.org": "CIS Controls v8, CIS Controls v7.1, Explore CIS Controls v8.1",
    "federalregister.gov": '{"count": 0}',
    "changes.json": updates.installed().model_dump_json(),
    "pypi.org": '{"info": {"version": "0.0.1"}}',
    "npmjs.org": '{"version": "0.0.1"}',
    "api.github.com": '{"tag_name": "v0.0.1"}',
}


@pytest.fixture(autouse=True)
def scanners_installed(monkeypatch):
    monkeypatch.setattr(updates, "installed_version", lambda s: s.tested)


def _web(asked=None, **changed):
    pages = PAGES | {k.replace("_", "."): v for k, v in changed.items()}

    def read(url):
        assert url.startswith("https://")
        if asked is not None:
            asked.append(url)
        page = next(text for part, text in pages.items() if part in url)
        if isinstance(page, Exception):
            raise page
        return page
    return read


def _of(report, name):
    return next(c for c in (report.rules, *report.frameworks, *report.scanners) if c.id == name)


def test_the_list_of_changes_fits_the_rules_and_frameworks():
    ours = updates.installed()
    assert ours.frameworks == {family: f.edition for family, f in CURRENT.items()}
    assert ours.digest == updates.digest(), (
        f"Rules or frameworks changed. Add a new version to app/data/changes.json, with the digest {updates.digest()}.")
    assert ours.changes[0].version == ours.version


def test_nothing_newer():
    report = updates.check(_web())
    assert report.newer() == []
    assert {c.id: c.state for c in report.frameworks} == {
        f.id: "current" if f.watch else "unknown" for f in CURRENT.values()}
    assert "no list that Clarix can read" in _of(report, "gdpr-2016").text


@pytest.mark.parametrize(("site", "page", "framework", "text"), [
    ("top10.owasp.org", "OWASP Top 10:2025 OWASP Top 10:2029", "owasp-2025", "edition 2029"),
    ("pcisecuritystandards.org", "PCI DSS v4.0.1 PCI DSS v4.1", "pci-4.0.1", "edition 4.1"),
    ("cisecurity.org", "CIS Controls v8.1 CIS Controls v10", "cis-8.1", "edition 10"),
    ("genai.owasp.org", "LLM Top 10 for 2026 AGENTIC TOP 10 2027", "owasp-agentic-2026", "edition 2027"),
    ("federalregister.gov", '{"count": 1, "results": [{"title": "A new rule", "type": "Rule", "publication_date": "2027-07-01"}, '
     '{"title": "Known", "type": "Rule", "publication_date": "2026-12-29"}]}',
     "hipaa-2013", "A new rule (Rule, 2027-07-01)"),
])
def test_a_publisher_has_something_newer(site, page, framework, text):
    report = updates.check(_web(**{site.replace(".", "_"): page}))
    assert [c.id for c in report.newer()] == [framework]
    assert text in report.newer()[0].text


def test_a_newer_clarix_says_what_it_brings():
    newest = updates.installed().model_copy(deep=True)
    newest.version, newest.frameworks["pci"] = "2099-01-01.2", "5.0"
    newest.changes[:0] = [updates.Change(version="2099-01-01.2", text="PCI DSS v5.0.")]
    report = updates.check(_web(changes_json=newest.model_dump_json()))
    assert [c.text for c in report.rules.changes] == ["PCI DSS v5.0."]
    assert "Update Clarix" in _of(report, "pci-4.0.1").text and _of(report, "pci-4.0.1").state == "newer"


def test_what_cannot_be_read_is_never_called_up_to_date(capsys, monkeypatch):
    broken = {site: updates.NotRead("the site could not be reached") for site in PAGES}
    for pages in (broken, dict.fromkeys(PAGES, "<html>Please log in</html>"), dict.fromkeys(PAGES, "[]")):
        report = updates.check(_web(**pages))
        assert {c.state for c in (report.rules, *report.frameworks, *report.scanners)} == {"unknown"}
    monkeypatch.setattr(updates, "_read", _web(**broken))
    assert main(["frameworks", "--check"]) == 0
    assert "9 of 9 could not be checked" in capsys.readouterr().out


def test_an_error_of_a_site_is_not_an_error_of_clarix(monkeypatch):
    def fail(*_args, **_kwargs):
        raise OSError("no network")
    monkeypatch.setattr(updates.urllib.request, "urlopen", fail)
    assert _of(updates.check(), "owasp-2025").text.startswith("Could not check: the site could not be reached")


def test_scanner_versions(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(updates, "_read", _web(pypi_org='{"info": {"version": "99.0"}}'))
    monkeypatch.setattr(updates, "installed_version", lambda s: None if s.id == "njsscan" else s.tested)
    assert main(["scanners", "--check"]) == 1
    out = capsys.readouterr().out
    assert "NEWER  Bandit" in out and "newest: 99.0" in out and "Clarix is tested with" in out
    assert "NEWER  njsscan" not in out and "ok     Gitleaks" in out

    monkeypatch.setattr(settings, "osv_offline", True)
    monkeypatch.setenv("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY", str(tmp_path))
    assert "No offline vulnerability data" in _of(updates.check(_web()), "osv-scanner").text
    (tmp_path / "osv-scalibr" / "PyPI").mkdir(parents=True)
    (tmp_path / "osv-scalibr" / "PyPI" / "all.zip").touch()
    assert "downloaded 0 days ago" in _of(updates.check(_web()), "osv-scanner").text


def test_a_scanner_version_is_written_down_once_and_dependabot_raises_it():
    backend = Path(__file__).parent.parent
    dockerfile = (backend / "Dockerfile").read_text(encoding="utf-8")
    images = re.findall(r"^FROM (ghcr\S+)", dockerfile, re.MULTILINE)
    # Two files have to name the images, so they must agree.
    assert images == re.findall(r"^FROM (\S+)", (backend / "app/data/scanners/images/Dockerfile").read_text(encoding="utf-8"), re.MULTILINE)
    assert not re.search(r"(==|@v?)\d", dockerfile), "write the version in app/data/scanners, where Dependabot sees it"
    assert all(re.fullmatch(r"\d+(\.\d+)+", s.tested) for s in SCANNERS if s.latest)

    covered = {folder for entry in yaml.safe_load((backend.parent / ".github/dependabot.yml").read_text(encoding="utf-8"))["updates"]
               for folder in entry.get("directories", [entry.get("directory")])}
    for folder in (backend / "app/data/scanners").iterdir():
        assert f"/backend/app/data/scanners/{folder.name}" in covered
        assert folder.name == "images" or f"app/data/scanners/{folder.name}/" in dockerfile


def test_github_can_read_its_files():
    """Dependabot leaves out every GitHub Action when one of these is broken."""
    files = list((Path(__file__).parent.parent.parent / ".github").rglob("*.yml"))
    assert files and all(yaml.safe_load(f.read_text(encoding="utf-8")) for f in files)


def test_the_app_looks_once_a_day_and_only_when_allowed(monkeypatch):
    asked = []
    monkeypatch.setattr(updates, "_read", _web(asked, top10_owasp_org="OWASP Top 10:2029"))
    from app.main import app
    client = TestClient(app, client=("127.0.0.1", 1), base_url="http://localhost")

    monkeypatch.setattr(settings, "update_check", False)
    assert client.get("/api/updates").json() is None and not asked and updates.note() == ""

    monkeypatch.setattr(settings, "update_check", True)
    assert client.get("/api/updates").json()["rules"]["state"] == "current"
    before = len(asked)
    assert client.get("/api/updates").status_code == 200 and len(asked) == before
    monkeypatch.setattr(updates, "_EVERY", timedelta(0))
    client.get("/api/updates")
    assert len(asked) == 2 * before
    assert client.post("/api/updates/check").json()["frameworks"][4]["state"] == "newer"
    assert "OWASP Top 10:2025" in updates.note()


def test_a_scan_does_not_look_but_repeats_the_last_answer(tmp_path, monkeypatch, capsys):
    updates.check(_web(top10_owasp_org="OWASP Top 10:2029"))
    monkeypatch.setattr(updates, "_read", lambda url: pytest.fail("a scan must not look for updates"))
    (tmp_path / "a.py").write_text("x = 1\n")
    main(["scan", str(tmp_path), "--scanners", "none"])
    assert "something newer for: OWASP Top 10:2025" in capsys.readouterr().err


def test_the_last_answer_ends_when_a_scanner_that_it_names_was_updated(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", str(tmp_path))
    versions = {"checkov": "3.0.0", "gitleaks": None}
    monkeypatch.setattr(updates, "installed_version", lambda s: versions.get(s.id, s.tested))
    updates.check(_web(pypi_org='{"info": {"version": "3.0.1"}}'))
    assert "Checkov" in updates.note()
    versions["gitleaks"] = "8.0.0"
    assert updates.last() is None and updates.note() == ""
    versions["gitleaks"], versions["checkov"] = None, "3.0.1"
    assert updates.last() is None and updates.note() == ""


def test_a_damaged_copy_of_the_last_answer_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", str(tmp_path))
    for text in ("{", "[]", json.dumps({"version": updates.installed().version, "report": {"at": 1}})):
        (tmp_path / "updates.json").write_text(text)
        assert updates.last() is None
    updates.check(_web())
    assert updates.last()


def test_only_known_sites_are_asked():
    asked = []
    updates.check(_web(asked))
    assert len(asked) == len(set(asked)) == 1 + 5 + sum(bool(s.latest) for s in SCANNERS)
    assert all(f.watch["url"].startswith("https://") for f in FRAMEWORKS.values() if f.watch)
