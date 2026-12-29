"""Run the real scanners on sample code, and compare what Clarix reads from their reports.

The other tests use saved reports, so they cannot notice that a new version of a
scanner writes a different one. This one can. CI runs it in the Docker image for
every pull request:

    docker build -t clarix backend
    docker run --rm -v "$PWD/backend/tests:/trial:ro" --entrypoint python clarix /trial/scanner_trial.py

It needs a network, because OSV-Scanner looks the sample package up. It exits with 1
when a scanner does not run, is not the version Clarix says it is tested with, or no
longer finds what it has to. Findings that are new do not fail it, but are listed.
"""
import http.server
import sys
import tempfile
import threading
from pathlib import Path

from app.core.models import Issue
from app.services import load_test
from app.services.external_scanners import SCANNERS, run_scanners

_BRANCHES = "".join(f"  if (x === {n}) y += {n};\n" for n in range(25))
# Written here and not as files, so that nothing takes them for a part of Clarix.
SAMPLES = {
    "app/run.py": "import subprocess\nimport time\n\n\ndef run(x):\n    subprocess.call(x, shell=True)\n\n\n"
                  "async def wait():\n    time.sleep(1)\n",
    "app/settings.py": 'KEY = "AKIA' + 'Q3EGRZ7PLM5TBNXA"\n',
    "web/server.js": "const express = require('express');\nconst { exec } = require('child_process');\nconst app = express();\n"
                     "app.get('/run', (req, res) => {\n  exec('ls ' + req.query.dir);\n  res.send('ok');\n});\n",
    "web/slow.js": "async function all(ids) {\n  for (const id of ids) {\n    await load(id);\n  }\n}\n"
                   f"function many(x) {{\n  let y = 0;\n{_BRANCHES}  return y;\n}}\n",
    "infra/main.tf": 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n  acl    = "public-read"\n}\n',
    "infra/Dockerfile": "FROM ubuntu:latest\nRUN apt-get update\n",
    "requirements.txt": "django==3.2\n",
}
# By scanner: the rule, the severity, the file and the line that Clarix has to show.
FINDINGS = {
    "bandit": {("B602", "high", "app/run.py", 6)},
    "njsscan": {("generic_os_command_exec", "high", "web/server.js", 5)},
    "gitleaks": {("aws-access-token", "critical", "app/settings.py", 1)},
    "osv-scanner": {("PyPI/django", "critical", "requirements.txt", None)},
    "checkov": {("CKV_AWS_20", "high", "infra/main.tf", 1), ("CKV_DOCKER_7", "medium", "infra/Dockerfile", 1)},
    "ruff": {("ASYNC251", "medium", "app/run.py", 10)},
    "oxlint": {("no-await-in-loop", "low", "web/slow.js", 3), ("complexity", "low", "web/slow.js", 6)},
}
# A file that a scanner cannot read has to be reported as not checked.
BROKEN = {"bad.py": "def broken(:\n", "bad.js": "function ( {{{\n", "bad.tf": 'resource "aws_s3_bucket" {{{\n'}
UNREAD = {"bandit": "bad.py", "njsscan": "bad.js", "ruff": "bad.py", "oxlint": "bad.js", "checkov": "bad.tf"}


def _shown(issue: Issue) -> tuple[str, str, str, int | None]:
    return (issue.rule_id or "").partition(":")[2], issue.severity.value, issue.file, issue.line


def _scan(files: dict[str, str]):
    with tempfile.TemporaryDirectory() as folder:
        for name, text in files.items():
            path = Path(folder, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return run_scanners(folder, [s for s in SCANNERS if s.tested], max_file_size_kb=1000, timeout=300)


def try_scanners() -> dict[str, tuple[str, list[str], int]]:
    """By scanner: its version, what is wrong, and the number of other findings."""
    results, broken = _scan(SAMPLES), _scan(BROKEN)
    unread = {r.id: r.unread_files for r in broken.runs}
    tried = {}
    for scanner, run in zip([s for s in SCANNERS if s.tested], results.runs, strict=True):
        found = {_shown(i) for i in results.issues if i.source == run.id}
        wrong = []
        if run.status != "completed":
            wrong.append(f"{run.status}: {run.detail}")
        if run.version != scanner.tested:
            wrong.append(f"this is version {run.version or 'unknown'}, and Clarix says {scanner.tested}")
        for expected in sorted(FINDINGS[run.id] - found, key=str):
            wrong.append(f"did not find {expected}")
        if run.id in UNREAD and UNREAD[run.id] not in unread[run.id]:
            wrong.append(f"did not say that it could not read {UNREAD[run.id]}")
        others = sorted(found - FINDINGS[run.id], key=str)
        print(f"{run.name} {run.version}: {'; '.join(wrong) or 'ok'}")
        for other in others:
            print(f"    also found {other}")
        tried[run.name] = (run.version, wrong, len(others))
    return tried


def try_load_test() -> list[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
    server.RequestHandlerClass.log_message = lambda *_: None  # type: ignore[method-assign]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    request = load_test.LoadTestRequest(urls=[f"http://127.0.0.1:{server.server_port}/"], users=[2], seconds=1)
    try:
        [step] = load_test.run(request, ["127.0.0.1"]).steps
    except Exception as e:  # any error is an answer here
        return [f"{type(e).__name__}: {e}"]
    finally:
        server.shutdown()
    return [] if step.requests and not step.error_percent else [f"the load test counted {step}"]


def main() -> int:
    tried = try_scanners()
    tried["Vegeta (load tests)"] = ("", try_load_test(), 0)
    lines = ["## Scanner trial", "", "| Program | Version | Works with Clarix | Other findings |", "|---|---|---|---|"]
    lines += [f"| {name} | {version} | {'❌ ' + '; '.join(wrong) if wrong else '✅'} | {others} |"
              for name, (version, wrong, others) in tried.items()]
    print("\n".join(["", *lines]))
    return 1 if any(wrong for _, wrong, _ in tried.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
