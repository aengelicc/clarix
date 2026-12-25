"""Runs open-source scanners and turns their results into Clarix findings.

Each scanner is a separate program with its own license, chosen so that Clarix
can be hosted and sold. A scanner that is not installed is reported as missing.

A scanned repository is untrusted. Several of these tools read settings from
the folder they scan, which could hide findings or, with Checkov, run code. So
they are given a copy of the repository without links or scanner settings, an
empty working folder, and an environment without Clarix's keys.
"""
import contextlib
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pathspec

from app.core.models import SEVERITY_ORDER, Category, Issue, ScannerRun, Severity
from app.services import weaknesses
from app.services.file_utils import SKIP_DIRS, load_gitignore_specs

# Settings that scanners load from the repository they scan.
_SCANNER_SETTINGS = {
    ".bandit", ".checkov.yaml", ".checkov.yml", ".checkov.baseline", ".gitleaks.toml", ".gitleaksignore",
    ".njsscan", ".semgrepignore", ".semgrep.yml", "osv-scanner.toml",
}

_ENVIRONMENT = {
    "PATH", "HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "APPDATA",
    "LOCALAPPDATA", "PROGRAMDATA", "PATHEXT", "COMSPEC", "LANG", "LC_ALL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",
}


# Comments that make semgrep and njsscan skip a line, which neither can turn off.
# The other scanners have an option for theirs. Same length, so positions hold.
_JS_IGNORE = re.compile(rb"(nos)e(m)|(njsscan-ignor)e", re.IGNORECASE)


def _find_program(name: str) -> str | None:
    """Like shutil.which, but never looks in the current folder.

    On Windows shutil.which starts there, and that folder can be the untrusted
    repository, which could contain its own gitleaks.exe.
    """
    endings = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if sys.platform == "win32" else [""]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(folder):
            continue
        for ending in endings:
            path = os.path.join(folder, name + ending)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
    return None


class ScannerError(Exception):
    """The scanner did not finish. The message is safe to show."""


class _Cancelled(Exception):
    pass


@dataclass
class Result:
    issues: list[Issue] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)  # files the scanner could not parse


@dataclass(frozen=True)
class Scanner:
    id: str
    name: str
    license: str
    covers: str  # completes "... were not checked"
    files: tuple[str, ...]  # .gitignore-style patterns for files it can check; empty means any
    weaknesses: tuple[str, ...]  # what it can find, for the compliance checklists
    install: dict[str, str]  # command by platform, "*" for the rest
    arguments: Callable[[Path, Path], list[str]]  # (code, report file)
    parse: Callable[[Any, Path], Result]
    ok_codes: tuple[int, ...] = (0, 1)

    def command(self) -> list[str] | None:
        path = _find_program(self.id)
        if path:
            return [path]
        if self.id == "bandit" and importlib.util.find_spec("bandit"):
            return [sys.executable, "-m", "bandit"]  # installed with Clarix, but not on PATH
        return None

    def install_command(self) -> str:
        return self.install.get(sys.platform) or self.install["*"]


def _issue(scanner: str, rule: str, weakness: str | None, severity: Severity, file: str, line: int | None,
           description: str, recommendation: str = "", cwe: int | None = None, snippet: str | None = None) -> Issue:
    if not recommendation:
        recommendation = weaknesses.WEAKNESSES[weakness].fix if weakness else "Review this finding."
    return Issue(
        category=Category.SECURITY, severity=severity, file=file, line=line or None, description=description,
        recommendation=recommendation, code_snippet=snippet, source=scanner, rule_id=f"{scanner}:{rule}",
        weakness=weakness, cwe=f"CWE-{cwe}" if cwe else None,
    )


def _relative(path: str, code: Path) -> str:
    return Path(path).relative_to(code).as_posix()


# --- Bandit: Python code -------------------------------------------------------

# Checks that only note an import or an assert say nothing about how it is used.
_BANDIT_SKIP = "B101," + ",".join(f"B{n}" for n in range(401, 416))
# Where Bandit's CWE is broader than what the check looks for.
_BANDIT_WEAKNESS = {"B102": "code-injection", "B201": "debug-mode", "B506": "deserialization"}


def _parse_bandit(data: Any, code: Path) -> Result:
    result = Result(unread=[_relative(e["filename"], code) for e in data.get("errors", [])])
    for r in data["results"]:
        cwe = (r.get("issue_cwe") or {}).get("id")
        weakness = _BANDIT_WEAKNESS.get(r["test_id"]) or weaknesses.from_cwe(cwe)
        result.issues.append(_issue(
            "bandit", r["test_id"], weakness, Severity(r["issue_severity"].lower()),
            _relative(r["filename"], code), r["line_number"], r["issue_text"],
            recommendation="" if weakness else f"See {r['more_info']}",
            cwe=None if r["test_id"] in _BANDIT_WEAKNESS else cwe,
        ))
    return result


# --- njsscan: JavaScript and TypeScript code -----------------------------------

_NJSSCAN_SEVERITY = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}


def _parse_njsscan(data: Any, code: Path) -> Result:
    errors = data.get("errors", [])
    if "semgrep not found" in str(errors):
        raise ScannerError("semgrep, which it needs, is not installed next to it")
    unreadable = {e["path"] for e in errors if isinstance(e, dict) and e.get("level") == "warn" and e.get("path")}
    if any(not isinstance(e, dict) or e.get("path") not in unreadable for e in errors):
        raise ScannerError("it reported an error")
    result = Result(unread=[_relative(p, code) for p in sorted(unreadable)])
    for section in ("nodejs", "templates"):
        for rule, found in data.get(section, {}).items():
            meta = found["metadata"]
            digits = meta.get("cwe", "").removeprefix("CWE-").split(":")[0]
            cwe = int(digits) if digits.isdigit() else None
            for f in found.get("files", []):
                result.issues.append(_issue(
                    "njsscan", rule, weaknesses.from_cwe(cwe), _NJSSCAN_SEVERITY.get(meta["severity"], Severity.MEDIUM),
                    _relative(f["file_path"], code), f["match_lines"][0],
                    meta["description"].split(". ")[0].rstrip(".") + ".", cwe=cwe,
                ))
    return result


# --- Gitleaks: secrets ---------------------------------------------------------


def _parse_gitleaks(data: Any, code: Path) -> Result:
    return Result([
        _issue(
            "gitleaks", r["RuleID"], "secret",
            # The generic rule goes by names and randomness, the others by a known format.
            Severity.HIGH if r["RuleID"].startswith(("generic", "curl")) else Severity.CRITICAL,
            _relative(r["File"], code), r["StartLine"], f"{r['Description'].rstrip('.')} ({r['RuleID']}).",
        )
        for r in data or []
    ])


# --- OSV-Scanner: known vulnerabilities in dependencies ------------------------


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(p) if p.isdigit() else 0 for p in version.lstrip("v").replace("-", ".").replace("+", ".").split("."))


def _fixed_in(vulnerability: dict, name: str, current: str) -> str | None:
    """The first version after `current` that fixes one vulnerability."""
    fixes = [
        event["fixed"]
        for affected in vulnerability.get("affected", [])
        if affected.get("package", {}).get("name", "").lower() == name.lower()
        for r in affected.get("ranges", []) if r.get("type") != "GIT"
        for event in r.get("events", []) if "fixed" in event
    ]
    return min((f for f in fixes if _version_key(f) > _version_key(current)), key=_version_key, default=None)


def _osv_severity(groups: list[dict]) -> Severity:
    if any(i.startswith("MAL-") for g in groups for i in g["ids"]):
        return Severity.CRITICAL  # the package itself is malicious
    scores = [float(g["max_severity"]) for g in groups if g.get("max_severity")]
    worst = max(scores, default=5.0)
    return (Severity.CRITICAL if worst >= 9 else Severity.HIGH if worst >= 7
            else Severity.MEDIUM if worst >= 4 else Severity.LOW)


def _is_range(file: Path, name: str, version: str) -> bool:
    """True for "django>=3.2" in a requirements file. OSV-Scanner looks up 3.2, which may not be what is installed."""
    if not file.name.startswith("requirements"):
        return False
    wanted = re.sub(r"[-_.]+", "-", name).lower()
    for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"\s*([\w.-]+)\s*(?:\[[^]]*\])?\s*([^#;]*)", line)
        if m and re.sub(r"[-_.]+", "-", m[1]).lower() == wanted:
            return version in m[2] and "==" not in m[2]
    return False


def _parse_osv(data: Any, code: Path) -> Result:
    result = Result()
    for source in data.get("results") or []:
        file = _relative(source["source"]["path"], code)
        for p in source["packages"]:
            package, groups = p["package"], p.get("groups") or []
            if not groups:
                continue
            name, version = package["name"], package["version"]
            by_id = {v["id"]: v for v in p.get("vulnerabilities", [])}
            fixes = [
                _fixed_in(next((by_id[i] for i in g["ids"] if i in by_id), {}), name, version) for g in groups
            ]
            known = [f for f in fixes if f]
            advice = f"Upgrade {name} to {max(known, key=_version_key)} or later." if known else ""
            if len(known) < len(fixes):
                n = len(fixes) - len(known)
                advice += f" {n} of these {'has' if n == 1 else 'have'} no known fix, so consider replacing the package."
            groups = sorted(groups, key=lambda g: -float(g.get("max_severity") or 0))
            ids = [next((a for a in [*g["ids"], *g.get("aliases", [])] if a.startswith("CVE-")), g["ids"][0])
                   for g in groups]
            shown = ", ".join(ids[:5]) + (f" and {len(ids) - 5} more" if len(ids) > 5 else "")
            count = "a known vulnerability" if len(ids) == 1 else f"{len(ids)} known vulnerabilities"
            severity, text = _osv_severity(groups), f"{name} {version} has {count}: {shown}."
            if _is_range(code / file, name, version):
                severity = min(severity, Severity.MEDIUM, key=lambda s: SEVERITY_ORDER.index(s.value))
                text = f"This file allows {name} {version}, which has {count}: {shown}. A newer version may be installed."
                advice = advice.replace("Upgrade", "Raise the minimum version of", 1)
            result.issues.append(_issue(
                "osv-scanner", f"{package['ecosystem']}/{name}", "vulnerable-dependency", severity,
                file, None, text, advice.strip(),
            ))
    return result


# --- Checkov: infrastructure files ---------------------------------------------

# Free Checkov gives no severities. These checks mean direct exposure.
_CHECKOV_HIGH = {
    "CKV_AWS_17", "CKV_AWS_20", "CKV_AWS_24", "CKV_AWS_25", "CKV_AWS_57", "CKV_K8S_16", "CKV_GHA_2",
}


def _parse_checkov(data: Any, code: Path) -> Result:
    result = Result()
    for report in data if isinstance(data, list) else [data]:
        found = report.get("results")
        if not found:
            continue  # nothing to check
        result.unread += [_relative(p, code) for p in found.get("parsing_errors", [])]
        # "Skipped" ones were silenced by a comment in the scanned file.
        for c in [*found.get("failed_checks", []), *found.get("skipped_checks", [])]:
            result.issues.append(_issue(
                "checkov", c["check_id"], "infrastructure",
                Severity.HIGH if c["check_id"] in _CHECKOV_HIGH else Severity.MEDIUM,
                c["file_path"].replace("\\", "/").lstrip("/"), (c.get("file_line_range") or [None])[0],
                f"{c['resource'].replace(str(code), '').lstrip('/')}: this check failed: {c['check_name']}",
            ))
    return result


# --- registry ------------------------------------------------------------------

_JS = ("*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs", "*.vue", "*.ejs", "*.hbs", "*.pug", "*.html")
_JS_SUFFIXES = tuple(pattern[1:] for pattern in _JS)
_DEPENDENCY_FILES = (
    "requirements*.txt", "Pipfile.lock", "poetry.lock", "pdm.lock", "uv.lock", "pylock.toml", "package-lock.json",
    "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "pom.xml", "gradle.lockfile",
    "verification-metadata.xml", "go.mod", "Cargo.lock", "Gemfile.lock", "gems.locked", "composer.lock",
    "packages.lock.json", "packages.config", "*.deps.json", "pubspec.lock", "mix.lock", "conan.lock", "renv.lock",
    "cabal.project.freeze", "stack.yaml.lock",
)
_IAC = ("*.tf", "*.tf.json", "Dockerfile*", "*.dockerfile", "*.yml", "*.yaml", "*.json", "*.bicep", "*.template")
_IAC_FRAMEWORKS = (
    "terraform", "cloudformation", "kubernetes", "dockerfile", "arm", "bicep", "serverless", "ansible",
    "github_actions", "gitlab_ci", "circleci_pipelines", "azure_pipelines", "bitbucket_pipelines",
)

SCANNERS: tuple[Scanner, ...] = (
    Scanner(
        "bandit", "Bandit", "Apache-2.0", "Python code patterns", ("*.py",),
        ("sql-injection", "command-injection", "code-injection", "deserialization", "xss", "xxe",
         "tls-verification", "weak-crypto", "weak-random", "debug-mode"),
        {"*": "pip install bandit"},
        lambda code, out: ["-r", str(code), "-f", "json", "-o", str(out), "-q", "--ignore-nosec", "-s", _BANDIT_SKIP],
        _parse_bandit,
    ),
    Scanner(
        "njsscan", "njsscan", "LGPL-3.0", "JavaScript and TypeScript code patterns", _JS,
        ("sql-injection", "nosql-injection", "command-injection", "code-injection", "deserialization", "xss", "xxe",
         "path-traversal", "ssrf", "open-redirect", "tls-verification", "weak-crypto", "insecure-cookie"),
        {"*": "pipx install njsscan --include-deps"},
        lambda code, out: ["--json", "-o", str(out), str(code)],
        _parse_njsscan,
    ),
    Scanner(
        "gitleaks", "Gitleaks", "MIT", "secret formats", (), ("secret",),
        {"darwin": "brew install gitleaks", "win32": "winget install Gitleaks.Gitleaks",
         "*": "brew install gitleaks (or download it from https://github.com/gitleaks/gitleaks/releases)"},
        lambda code, out: ["dir", str(code), "-f", "json", "-r", str(out), "--redact", "--no-banner",
                           "--ignore-gitleaks-allow", "--exit-code", "0"],
        _parse_gitleaks, ok_codes=(0,),
    ),
    Scanner(
        "osv-scanner", "OSV-Scanner", "Apache-2.0", "known vulnerabilities in dependencies", _DEPENDENCY_FILES,
        ("vulnerable-dependency",),
        {"darwin": "brew install osv-scanner", "win32": "winget install Google.OSVScanner",
         "*": "brew install osv-scanner (or download it from https://github.com/google/osv-scanner/releases)"},
        lambda code, out: ["scan", "source", "-r", "--no-ignore", "--no-resolve", "--no-call-analysis=all",
                           "--format", "json", "--output-file", str(out), *_osv_offline(), str(code)],
        _parse_osv, ok_codes=(0, 1, 128),
    ),
    Scanner(
        "checkov", "Checkov", "Apache-2.0", "infrastructure settings", _IAC, ("infrastructure",),
        {"*": "pipx install checkov"},
        lambda code, out: ["-d", str(code), "-o", "json", "--output-file-path", str(out.parent), "--compact",
                           "--skip-download", "--soft-fail", "--framework", *_IAC_FRAMEWORKS],
        _parse_checkov, ok_codes=(0,),
    ),
)


def _osv_offline() -> list[str]:
    from app.core.config import settings
    return ["--offline", "--download-offline-databases"] if settings.osv_offline else []


def select(names: str) -> list[Scanner]:
    """Scanners for a comma-separated list, "all" or "none"."""
    wanted = {n.strip().lower() for n in names.split(",") if n.strip()}
    if wanted == {"none"}:
        return []
    unknown = wanted - {s.id for s in SCANNERS} - {"all"}
    if unknown:
        raise ValueError(f"Unknown scanner: {', '.join(sorted(unknown))}. Choose from: "
                         f"{', '.join(s.id for s in SCANNERS)}, all, none.")
    return [s for s in SCANNERS if "all" in wanted or not wanted or s.id in wanted]


# --- running -------------------------------------------------------------------


def _copy_code(repo: Path, code: Path, max_file_size_kb: int, exclude: Sequence[str]) -> list[str]:
    """Copy regular files, and return their paths. Links and scanner settings stay behind."""
    gitignore = load_gitignore_specs(str(repo))
    excluded = pathspec.PathSpec.from_lines("gitwildmatch", exclude)
    copied = []
    skip = SKIP_DIRS - {".github"}
    for root, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in skip and not (Path(root) / d).is_symlink()]
        for name in names:
            source = Path(root) / name
            relative = source.relative_to(repo).as_posix()
            if name.lower() in _SCANNER_SETTINGS or excluded.match_file(relative):
                continue
            if gitignore and gitignore.match_file(relative):
                continue
            try:
                if source.is_symlink() or not source.is_file() or source.stat().st_size > max_file_size_kb * 1024:
                    continue
                target = code / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
                if name.lower().endswith(_JS_SUFFIXES):
                    text = target.read_bytes()
                    if _JS_IGNORE.search(text):
                        target.write_bytes(_JS_IGNORE.sub(rb"\1\g<3>3\2", text))
            except OSError:
                continue
            copied.append(relative)
    # Without this file semgrep, which njsscan uses, skips folders such as tests/.
    (code / ".semgrepignore").touch()
    return copied


def _environment(command: list[str]) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() in _ENVIRONMENT}
    # njsscan looks for semgrep on PATH, and pipx or uv put it next to njsscan's real location.
    env["PATH"] = os.pathsep.join([str(Path(command[0]).resolve().parent), env.get("PATH", "")])
    return env | {"PYTHONUTF8": "1", "NO_COLOR": "1", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}


def _kill(process: subprocess.Popen) -> None:
    """Stop the scanner and everything it started."""
    if sys.platform == "win32":
        taskkill = os.path.join(os.environ["SYSTEMROOT"], "System32", "taskkill.exe")
        subprocess.run([taskkill, "/F", "/T", "/PID", str(process.pid)], capture_output=True, check=False)
    else:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    process.wait()


def _execute(command: list[str], work: Path, timeout: float, cancel: threading.Event | None) -> int:
    empty = work / "empty"
    empty.mkdir(exist_ok=True)
    with open(work / "log.txt", "wb") as log:
        process = subprocess.Popen(
            command, cwd=empty, env=_environment(command), stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        try:
            while True:
                try:
                    return process.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    if cancel and cancel.is_set():
                        raise _Cancelled from None
                    if time.monotonic() > deadline:
                        raise ScannerError(f"stopped after {timeout:.0f} seconds") from None
        finally:
            if process.poll() is None:
                _kill(process)


def _version(command: list[str], work: Path, timeout: float, cancel: threading.Event | None) -> str:
    """The version that ran, as evidence for an auditor. Empty when the scanner does not say."""
    _execute([*command, "--version"], work, min(timeout, 60), cancel)
    found = re.search(r"\d+\.\d+(\.\d+)?", (work / "log.txt").read_text(encoding="utf-8", errors="replace"))
    return found[0] if found else ""


def _run_one(scanner: Scanner, files: list[str], code: Path, work: Path, timeout: float,
             cancel: threading.Event | None) -> tuple[ScannerRun, list[Issue]]:
    run = ScannerRun(id=scanner.id, name=scanner.name, status="completed")
    if scanner.files and not any(pathspec.PathSpec.from_lines("gitwildmatch", scanner.files).match_files(files)):
        run.status = "not_applicable"
        return run, []
    command = scanner.command()
    if not command:
        run.status, run.detail = "missing", f"not installed, so {scanner.covers} were not checked with it"
        return run, []
    work.mkdir()
    report = work / ("results_json.json" if scanner.id == "checkov" else "report.json")
    try:
        run.version = _version(command, work, timeout, cancel)
        code_returned = _execute([*command, *scanner.arguments(code, report)], work, timeout, cancel)
        if code_returned not in scanner.ok_codes:
            raise ScannerError(f"exit code {code_returned}")
        if code_returned == 128 or not report.exists():
            if scanner.id == "osv-scanner":  # it found no package it knows
                return run, []
            raise ScannerError("it wrote no report")
        result = scanner.parse(json.loads(report.read_text(encoding="utf-8") or "null"), code)
    except _Cancelled:
        run.status, run.detail = "failed", "cancelled"
        return run, []
    except ScannerError as e:
        run.status, run.detail = "failed", str(e)
    except OSError as e:
        run.status, run.detail = "failed", f"it could not be started ({type(e).__name__})"
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        run.status, run.detail = "failed", "its report could not be read"
    else:
        run.findings = len(result.issues)
        if result.unread:
            run.status = "partial"
            run.detail = f"{len(result.unread)} file{'' if len(result.unread) == 1 else 's'} could not be parsed"
            run.unread_files = result.unread
        return run, result.issues
    log = (work / "log.txt").read_text(encoding="utf-8", errors="replace") if (work / "log.txt").exists() else ""
    print(f"[{scanner.id}] {run.detail}: {log[-2000:]}", flush=True)
    return run, []


def run_scanners(
    repo_path: str, scanners: Sequence[Scanner], *, max_file_size_kb: int, timeout: float,
    exclude: Sequence[str] = (), work_dir: Path | None = None, cancel: threading.Event | None = None,
    on_progress: Callable[[str, int, int], None] | None = None,
) -> tuple[list[ScannerRun], list[Issue], set[str]]:
    """Run the scanners side by side. A scanner that fails never fails the scan.

    Also returns the files that were given to them.
    """
    if not scanners:
        return [], [], set()
    with tempfile.TemporaryDirectory(prefix="clarix_scan_", dir=work_dir, ignore_cleanup_errors=True) as temp:
        base = Path(temp).resolve()
        code = base / "code"
        code.mkdir()
        files = _copy_code(Path(repo_path).resolve(), code, max_file_size_kb, exclude)
        results = {}
        if on_progress:
            on_progress("Running scanners", 0, len(scanners))
        with ThreadPoolExecutor(max_workers=len(scanners)) as pool:
            futures = {pool.submit(_run_one, s, files, code, base / s.id, timeout, cancel): s for s in scanners}
            for done, future in enumerate(as_completed(futures), 1):
                results[futures[future].id] = future.result()
                if on_progress:
                    on_progress(f"Running scanners: {futures[future].name} is done", done, len(scanners))
    runs = [results[s.id][0] for s in scanners]
    return runs, [issue for s in scanners for issue in results[s.id][1]], set(files)
