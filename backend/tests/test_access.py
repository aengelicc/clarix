"""Who can call the API, what it will clone, and which files it will read."""
import base64
import os

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app
from app.services import ingestion, rules_store
from app.services.context import build_context_for_file
from app.services.file_utils import discover_files

TOKEN = "ghp_" + "x" * 36


def _client(host="127.0.0.1", base_url="http://localhost", **kwargs):
    return TestClient(app, base_url=base_url, client=(host, 50000), **kwargs)


@pytest.fixture(autouse=True)
def _default_settings(monkeypatch):
    for name, value in {
        "api_secret_token": None, "allow_unauthenticated": False, "allowed_local_paths": None, "github_pat": None,
    }.items():
        monkeypatch.setattr(settings, name, value)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.py").write_text("x = 1\n")
    return root


def _scan(client, source):
    return client.post("/api/analyze", json={"source": str(source), "analysis_mode": "static"})


# --- access ------------------------------------------------------------------


def test_without_a_token_only_this_machine_has_access():
    assert _client().get("/api/rules").status_code == 200
    assert _client(host="::ffff:127.0.0.1").get("/api/rules").status_code == 200
    assert _client(host="10.0.0.5").get("/api/rules").status_code == 401


def test_foreign_host_name_is_refused():
    """A website can point its own domain at 127.0.0.1."""
    assert _client(base_url="http://evil.example").get("/api/rules").status_code == 401


def test_token_is_required_once_set(monkeypatch):
    monkeypatch.setattr(settings, "api_secret_token", "s3cret")
    remote = _client(host="10.0.0.5", base_url="https://clarix.example")
    assert remote.get("/api/rules").status_code == 401
    assert _client().get("/api/rules").status_code == 401
    assert remote.get("/api/rules", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert remote.get("/api/rules", headers={"Authorization": "Bearer s3cret"}).status_code == 200


def test_health_check_stays_open():
    assert _client(host="10.0.0.5").get("/api/health").status_code == 200


@pytest.mark.parametrize("path", ["/api/analyze", "/api/analyze/stream", "/api/analyze/sarif"])
def test_remote_callers_cannot_scan_server_folders(monkeypatch, repo, path):
    monkeypatch.setattr(settings, "allow_unauthenticated", True)
    client = _client(host="10.0.0.5")
    body = {"source": str(repo), "analysis_mode": "static"}
    assert client.post(path, json=body).status_code == 403
    monkeypatch.setattr(settings, "allowed_local_paths", str(repo))
    assert client.post(path, json=body).status_code == 200
    assert _scan(client, "/etc").status_code == 400


def test_local_scan_still_works(repo):
    assert _scan(_client(), repo).status_code == 200


def test_cancel_needs_a_job_id():
    assert _client().post("/api/analyze/cancel", json={}).status_code == 400


def test_internal_errors_are_not_shown(monkeypatch, repo):
    def boom(*args, **kwargs):
        raise RuntimeError(f"secret {TOKEN}")
    monkeypatch.setattr("app.api.analysis.discover_files", boom)
    response = _scan(_client(raise_server_exceptions=False), repo)
    assert response.status_code == 500
    assert TOKEN not in response.text


# --- cloning -----------------------------------------------------------------


@pytest.mark.parametrize("url", [
    "http://github.com/a/b",
    "https://evil.example/a/b",
    "https://github.com@evil.example/a/b",
    "https://github.com.evil.example/a/b",
    "https://user:token@github.com/a/b",
    "https://github.com:8443/a/b",
    "https://127.0.0.1/a/b",
    "https://github.com/",
    "file:///etc",
    "ext::sh -c id",
])
def test_unexpected_clone_urls_are_refused(monkeypatch, url):
    monkeypatch.setattr(ingestion.Repo, "clone_from", lambda *a, **k: pytest.fail("git was started"))
    with pytest.raises(ingestion.IngestionError):
        ingestion.RepoIngestor(TOKEN).ingest(url)


def test_github_token_goes_only_to_github(monkeypatch):
    calls = []
    monkeypatch.setattr(ingestion.Repo, "clone_from", lambda url, path, **k: calls.append((url, k["env"])))
    ingestion.clone_repo("https://github.com/a/b", TOKEN)
    ingestion.clone_repo("https://gitlab.com/a/b", TOKEN)

    (github_url, github_env), (_, gitlab_env) = calls
    assert github_url == "https://github.com/a/b.git"
    encoded = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
    assert any(encoded in v for v in github_env.values())
    assert "http.https://github.com/.extraHeader" in github_env.values()
    assert not any(encoded in v or TOKEN in v for v in gitlab_env.values())


def test_clone_error_does_not_show_the_token(monkeypatch):
    monkeypatch.setattr(settings, "github_pat", TOKEN)

    def fail(*args, **kwargs):
        raise RuntimeError(f"could not read Password for 'https://{TOKEN}@github.com'")
    monkeypatch.setattr(ingestion.Repo, "clone_from", fail)
    response = _scan(_client(), "https://github.com/a/b")
    assert response.status_code == 400
    assert TOKEN not in response.text


# --- reading files -----------------------------------------------------------


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX")
def test_links_out_of_the_repository_are_not_read(tmp_path, repo):
    secret = tmp_path / "secret.json"
    secret.write_text('password = "server-only-secret"')
    (repo / "config.json").symlink_to(secret)
    (repo / "broken.py").symlink_to(repo / "missing.py")
    (repo / "inside.py").symlink_to(repo / "a.py")
    os.mkfifo(repo / "pipe.py")

    found = discover_files(str(repo), max_file_size_kb=100)
    assert [p.as_posix() for p, _, _ in found.files] == ["a.py", "inside.py"]
    assert {p for p, _ in found.not_scanned} == {"config.json", "broken.py", "pipe.py"}

    response = _scan(_client(), repo)
    assert "server-only-secret" not in response.text


def test_imports_cannot_pull_in_files_from_outside(tmp_path, repo):
    (tmp_path / "outside.js").write_text("const secret = 'outside-secret'")
    (repo / "helper.js").write_text("export const ok = 1")
    entry = repo / "index.js"
    entry.write_text("import a from '../outside'\nimport b from './helper'\n")
    context = build_context_for_file(repo, entry, "JavaScript", entry.read_text(), max_tokens=2000)
    assert "outside-secret" not in context
    assert "export const ok" in context


# --- rules that hang ---------------------------------------------------------


def test_slow_rule_is_rejected_when_added():
    with pytest.raises(ValueError, match="timed out"):
        rules_store._validate_pattern(r"^(\w|\w\w)*$")
