"""Background scans: they survive the caller, can be resumed, and never pay twice."""
import json
import threading
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app
from app.services import database, scans
from app.services.analyzer import CodeAnalyzer
from app.services.file_utils import discover_files

KEY = "sk-ant-secret-key"
PAT = "ghp_" + "x" * 36


class Provider:
    """Stands in for the Anthropic SDK and records which files it was sent."""

    def __init__(self):
        self.sent = []
        self.broken = set()      # files whose call fails
        self.gate = None         # when set, calls wait for it
        self.active = self.most_active = 0
        self._lock = threading.Lock()
        self.messages = SimpleNamespace(create=self._create)

    def _create(self, messages, **kwargs):
        prompt = messages[0]["content"]
        name = prompt.split("\n")[0].removeprefix("File: ") if prompt.startswith("File: ") else "synthesis"
        with self._lock:
            self.sent.append(name)
            self.active += 1
            self.most_active = max(self.most_active, self.active)
        try:
            if self.gate:
                self.gate.wait(10)
            if name in self.broken:
                raise RuntimeError("provider down")
        finally:
            with self._lock:
                self.active -= 1
        text = json.dumps({"issues": [], "summary": f"read {name}", "overall_assessment": "fine"})
        return SimpleNamespace(content=[SimpleNamespace(text=text)])


@pytest.fixture
def provider(monkeypatch):
    fake = Provider()
    monkeypatch.setattr("app.services.llm.LLMClient._init_client", lambda self: setattr(self, "client", fake))
    return fake


@pytest.fixture
def client(monkeypatch):
    for name, value in {
        "api_secret_token": None, "allow_unauthenticated": False, "allowed_local_paths": None,
        "github_pat": None, "anthropic_api_key": None, "openai_api_key": None, "ai_concurrency": 2,
    }.items():
        monkeypatch.setattr(settings, name, value)
    yield TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))
    for scan_id in list(scans._jobs):
        scans.cancel(scan_id)
    _until(lambda: not scans._jobs)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    for i in range(6):
        (root / f"m{i}.py").write_text(f"x = {i}\n")
    return root


def _until(condition):
    deadline = time.time() + 10
    while not (result := condition()):
        assert time.time() < deadline, "timed out"
        time.sleep(0.01)
    return result


def _start(client, repo, mode="per_file", **extra):
    body = {"source": str(repo), "analysis_mode": mode, "llm_provider": "anthropic", "api_key": KEY, **extra}
    response = client.post("/api/scans", json=body)
    assert response.status_code == 202, response.text
    return response.json()["id"]


def _get(client, scan_id):
    return client.get(f"/api/scans/{scan_id}").json()


def _wait(client, scan_id, status="completed"):
    _until(lambda: scan_id not in scans._jobs)
    scan = _get(client, scan_id)
    assert scan["status"] == status, scan
    return scan


def _resume(client, scan_id, **keys):
    return client.post(f"/api/scans/{scan_id}/resume", json={"confirm_cost": True, **(keys or {"api_key": KEY})})


def test_scan_runs_in_the_background_and_is_listed(client, repo):
    scan_id = _start(client, repo, "static", api_key=None)
    scan = _wait(client, scan_id)
    assert scan["has_report"] and scan["repo_name"] == "repo"
    assert client.get(f"/api/scans/{scan_id}/report").json()["coverage"]["files_scanned"] == 6
    assert [s["id"] for s in client.get("/api/scans").json()] == [scan_id]


def test_keys_are_never_saved(client, repo, provider):
    _wait(client, _start(client, repo, github_pat=PAT))
    saved = b"".join(p.read_bytes() for p in database.data_dir().iterdir() if p.is_file())
    assert b"m0.py" in saved
    assert KEY.encode() not in saved and PAT.encode() not in saved


@pytest.mark.parametrize("change", [
    {"source": "https://user:hunter2@github.com/a/b"},
    {"source": "/does/not/exist"},
    {"frameworks": ["nope"]},
    {"api_key": None},
])
def test_bad_requests_are_refused_and_not_saved(client, repo, change):
    body = {"source": str(repo), "llm_provider": "anthropic", "api_key": KEY, **change}
    assert client.post("/api/scans", json=body).status_code == 400
    assert client.get("/api/scans").json() == []


def test_ai_calls_run_side_by_side(client, repo, provider):
    provider.gate = threading.Event()
    scan_id = _start(client, repo)
    _until(lambda: provider.active == 2)
    provider.gate.set()
    _wait(client, scan_id)
    assert provider.most_active == 2


def test_report_does_not_depend_on_reply_order(repo):
    class Slow:
        provider = model = "stub"

        def analyze_file(self, path, *args, **kwargs):
            time.sleep(0.02 if path == "m0.py" else 0)
            return {"issues": [{"category": "security", "severity": "low", "description": path}]}

        def synthesize_project(self, *args, **kwargs):
            return {}

    found = discover_files(str(repo), max_file_size_kb=100)
    report = CodeAnalyzer(Slow(), ai_concurrency=4).analyze_repo(
        str(repo), found.files, "repo", "local", discovery=found,
    )
    assert [i.description for i in report.security_findings] == [f"m{i}.py" for i in range(6)]


def test_resume_after_a_killed_server_sends_only_the_rest(client, repo, provider):
    done = _start(client, repo)
    _wait(client, done)
    provider.sent.clear()
    (repo / "m3.py").write_text("changed = True\n")
    # What a killed server leaves behind: a scan that says it is still running.
    with database.connect() as db:
        db.execute("UPDATE scans SET status = 'running', report = NULL")
    leftover = database.clones_dir() / "clarix_old"
    leftover.mkdir()
    database.take_ownership()
    database.release_ownership()
    assert not leftover.exists()
    assert _get(client, done)["status"] == "interrupted"

    assert _resume(client, done).status_code == 202
    assert _wait(client, done)["has_report"]
    assert provider.sent.count("m3.py") == 1
    assert set(provider.sent) <= {"m3.py", "synthesis"}


def test_cancelled_scan_keeps_the_replies_it_has(client, repo, provider):
    provider.gate = threading.Event()
    scan_id = _start(client, repo)
    _until(lambda: provider.active == 2)
    assert client.post(f"/api/scans/{scan_id}/cancel").json()["message"] == "Stopping..."
    provider.gate.set()
    _wait(client, scan_id, "cancelled")
    paid = set(provider.sent)
    assert len(paid) == 2

    provider.sent.clear()
    _resume(client, scan_id)
    _wait(client, scan_id)
    assert not paid & set(provider.sent)
    assert len(provider.sent) == 6  # four files, the design and the summary


def test_failed_ai_files_can_be_resumed(client, repo, provider):
    provider.broken = {"m1.py", "m4.py"}
    scan_id = _start(client, repo)
    assert _wait(client, scan_id)["ai_unfinished"]

    provider.broken = set()
    provider.sent.clear()
    _resume(client, scan_id)
    assert not _wait(client, scan_id)["ai_unfinished"]
    assert set(provider.sent) - {"synthesis"} == {"m1.py", "m4.py"}
    ai = client.get(f"/api/scans/{scan_id}/report").json()["coverage"]["ai"]
    assert ai["files_reviewed"] == 6 and not ai["files_failed"]


def test_resume_needs_the_key_again(client, repo, provider):
    scan_id = _start(client, repo)
    _wait(client, scan_id)
    assert _resume(client, scan_id, api_key=None).status_code == 400


def test_failed_resume_keeps_the_old_report(client, repo, monkeypatch):
    scan_id = _start(client, repo, "static")
    _wait(client, scan_id)
    monkeypatch.setattr("app.services.pipeline.discover_files", lambda *a, **k: 1 / 0)
    _resume(client, scan_id)
    scan = _wait(client, scan_id, "failed")
    assert scan["has_report"] and "internal error" in scan["error"]


def test_running_scan_cannot_be_resumed_or_deleted(client, repo, provider):
    provider.gate = threading.Event()
    scan_id = _start(client, repo)
    assert _resume(client, scan_id).status_code == 409
    assert client.delete(f"/api/scans/{scan_id}").status_code == 409
    provider.gate.set()
    _wait(client, scan_id)
    assert client.delete(f"/api/scans/{scan_id}").status_code == 204
    assert client.get(f"/api/scans/{scan_id}").status_code == 404


def test_extra_scans_wait_their_turn(client, repo, provider, monkeypatch):
    monkeypatch.setattr(scans, "_slots", threading.BoundedSemaphore(1))
    provider.gate = threading.Event()
    first = _start(client, repo)
    _until(lambda: _get(client, first)["status"] == "running")
    second, third = _start(client, repo, "static"), _start(client, repo, "static")
    assert _get(client, second)["status"] == "queued"
    client.post(f"/api/scans/{third}/cancel")
    _wait(client, third, "cancelled")
    provider.gate.set()
    _wait(client, first)
    _wait(client, second)


def test_other_machines_cannot_resume_a_folder_scan(client, repo, monkeypatch):
    scan_id = _start(client, repo, "static")
    _wait(client, scan_id)
    monkeypatch.setattr(settings, "allow_unauthenticated", True)
    remote = TestClient(app, base_url="http://localhost", client=("10.0.0.5", 50000))
    assert _resume(remote, scan_id).status_code == 403


def test_two_servers_cannot_share_a_data_folder(monkeypatch):
    connect = database.sqlite3.connect
    monkeypatch.setattr(database.sqlite3, "connect", lambda *a, **k: connect(*a, **{**k, "timeout": 0.1}))
    database.take_ownership()
    try:
        owner = database._owner
        with pytest.raises(RuntimeError, match="Another Clarix server"):
            database.take_ownership()
        assert database._owner is owner
    finally:
        database.release_ownership()
    database.take_ownership()
    database.release_ownership()
