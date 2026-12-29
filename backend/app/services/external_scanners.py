"""Runs scanners as separate programs and turns their results into Clarix findings.

Except for those with a `script`, which are part of Clarix, they are open-source programs
with licenses that allow Clarix to be hosted and sold. A scanner that is not installed is reported as missing.

A scanned repository is untrusted. Several of these tools read settings from
the folder they scan, which could hide findings or, with Checkov, run code. So
they are given a copy of the repository without links or scanner settings, an
empty working folder, and an environment without Clarix's keys.
"""
import importlib.util
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pathspec

from app.core.models import SEVERITY_ORDER, Category, CodeMap, DesignReview, Issue, ScannerRun, Severity, WebRoute
from app.services import design, weaknesses
from app.services.ai_app_checks import OTHER_MANIFESTS
from app.services.codemap import TEST_CODE
from app.services.file_utils import SKIP_DIRS, Selection
from app.services.processes import Cancelled, ProcessError, execute, find_program

log = logging.getLogger(__name__)

# Settings that scanners load from the repository they scan.
_SCANNER_SETTINGS = {
    ".bandit", ".checkov.yaml", ".checkov.yml", ".checkov.baseline", ".gitleaks.toml", ".gitleaksignore",
    ".njsscan", ".semgrepignore", ".semgrep.yml", "osv-scanner.toml",
}

# Comments that make semgrep, njsscan and Oxlint skip code, which they cannot turn off.
# The other scanners have an option for theirs. Same length, so positions hold.
_JS_IGNORE = re.compile(rb"(nos)e(m)|(njsscan-ignor)e|((?:eslint|oxlint)-disabl)e", re.IGNORECASE)


@dataclass
class Result:
    issues: list[Issue] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)  # files the scanner could not parse
    unread_reasons: dict[str, str] = field(default_factory=dict)
    code_map: CodeMap | None = None
    uses: dict[str, list[str]] = field(default_factory=dict)  # a file to the files it imports
    routes: list[WebRoute] = field(default_factory=list)
    design_review: DesignReview | None = None
    ai_libraries: list[str] = field(default_factory=list)
    detail: str = ""  # in place of "N files could not be parsed"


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
    module: str = ""  # Python package that is installed with Clarix
    script: str = ""  # part of Clarix
    prints_report: bool = False  # to its output instead of a file
    tested: str = ""  # the version that Clarix is tested with, and that the Docker image has
    latest: str = ""  # where its newest version is listed

    def command(self) -> list[str] | None:
        if self.script:
            return [sys.executable, "-I", str(Path(__file__).with_name(self.script))]
        path = find_program(self.id)
        if path:
            return [path]
        if self.module and importlib.util.find_spec(self.module):
            return [sys.executable, "-m", self.module]  # not on PATH
        return None

    def install_command(self) -> str:
        return self.install.get(sys.platform) or self.install["*"]


def _issue(scanner: str, rule: str, weakness: str | None, severity: Severity, file: str, line: int | None,
           description: str, recommendation: str = "", cwe: int | None = None, snippet: str | None = None) -> Issue:
    if not recommendation:
        recommendation = weaknesses.WEAKNESSES[weakness].fix if weakness else "Review this finding."
    return Issue(
        category=weaknesses.WEAKNESSES[weakness].category if weakness else Category.SECURITY, severity=severity, file=file, line=line or None, description=description,
        recommendation=recommendation, code_snippet=snippet, source=scanner, rule_id=f"{scanner}:{rule}",
        weakness=weakness, cwe=f"CWE-{cwe}" if cwe else None,
    )


def _relative(path: str, code: Path) -> str:
    return Path(path).relative_to(code).as_posix()


# --- Bandit: Python code -------------------------------------------------------

# Checks that only note an import or an assert say nothing about how it is used.
_BANDIT_SKIP = "B101," + ",".join(f"B{n}" for n in range(401, 416))
# Where Bandit's CWE is broader than what the check looks for.
_BANDIT_WEAKNESS = {"B102": "code-injection", "B201": "debug-mode", "B506": "deserialization", "B615": "unpinned-model"}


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
        raise ProcessError("semgrep, which it needs, is not installed next to it")
    unreadable = {e["path"] for e in errors if isinstance(e, dict) and e.get("level") == "warn" and e.get("path")}
    if any(not isinstance(e, dict) or e.get("path") not in unreadable for e in errors):
        raise ProcessError("it reported an error")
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


# --- Ruff: slow and complex Python code ------------------------------------------

# Only checks for calls that stop every other request while they run, and for
# complexity. Ruff's "PERF" checks save microseconds, so they are left out.
_RUFF_RULES = {
    "ASYNC210": Severity.MEDIUM, "ASYNC212": Severity.MEDIUM, "ASYNC220": Severity.MEDIUM, "ASYNC221": Severity.MEDIUM,
    "ASYNC222": Severity.MEDIUM, "ASYNC250": Severity.MEDIUM, "ASYNC251": Severity.MEDIUM,
    "ASYNC230": Severity.LOW, "ASYNC240": Severity.LOW,  # local files, which are usually quick
    "C901": Severity.LOW,
}
_MAX_COMPLEXITY = 20


def _parse_ruff(data: Any, code: Path) -> Result:
    result = Result()
    for r in data:
        file = _relative(r["filename"], code)
        if r["code"] not in _RUFF_RULES:  # a syntax error
            if file not in result.unread:
                result.unread.append(file)
                result.unread_reasons[file] = f"line {r['location']['row']}: {r['message']}"
        elif file.endswith(".py") and not TEST_CODE.search(file):
            text = r["message"].replace("`", "")
            if r["code"] == "C901":
                text = f"This function has too many paths to test or change safely: {text}"
            result.issues.append(_issue(
                "ruff", r["code"], "complex-code" if r["code"] == "C901" else "blocking-async", _RUFF_RULES[r["code"]],
                file, r["location"]["row"], text.rstrip(".") + ".",
            ))
    return result


# --- Oxlint: slow and complex JavaScript and TypeScript code -----------------------

_OXLINT_RULES = {
    "eslint(no-await-in-loop)": ("await-in-loop", Severity.LOW, "Each step of this loop waits for the one before."),
    "oxc(no-accumulating-spread)": ("repeated-copy", Severity.MEDIUM,
                                    "This copies everything collected so far on every step, which gets slow with many items."),
    "react(jsx-no-constructed-context-values)": (
        "repeated-render", Severity.LOW,
        "This context value is new on every render, so every component that uses it renders again."),
    "eslint(complexity)": ("complex-code", Severity.LOW, ""),
}
_OXLINT_SETTINGS = {
    "plugins": ["oxc", "react"], "categories": {"correctness": "off"},
    "rules": {"no-await-in-loop": "warn", "oxc/no-accumulating-spread": "warn",
              "react/jsx-no-constructed-context-values": "warn", "complexity": ["warn", {"max": _MAX_COMPLEXITY}]},
}


def _oxlint_arguments(code: Path, out: Path) -> list[str]:
    settings_file = out.with_name("oxlintrc.json")
    settings_file.write_text(json.dumps(_OXLINT_SETTINGS), encoding="utf-8")
    return ["-c", str(settings_file), "--disable-nested-config", "--no-ignore", "--format", "json", str(code)]


def _parse_oxlint(data: Any, code: Path) -> Result:
    result = Result()
    for d in data["diagnostics"]:
        file = _relative(d["filename"], code)
        if d.get("code") not in _OXLINT_RULES:
            result.unread += [file] if file not in result.unread else []  # a syntax error
        elif not TEST_CODE.search(file):
            weakness, severity, text = _OXLINT_RULES[d["code"]]
            text = text or f"This function has too many paths to test or change safely: {d['message'].rstrip('.')}."
            result.issues.append(_issue(
                "oxlint", d["code"].split("(")[1].rstrip(")"), weakness, severity, file, d["labels"][0]["span"]["line"], text,
            ))
    return result


# --- Code map: imports, queries in loops -------------------------------------------


def _parse_codemap(data: Any, code: Path) -> Result:
    result = Result(unread=data["unread"], unread_reasons=data["reasons"], code_map=CodeMap(**data["map"]),
                    uses=data["uses"])
    for f in data["findings"]:
        rule, severity = f["rule"], Severity.LOW
        if rule == "query-in-loop":
            severity = Severity.MEDIUM
            text = f"This queries the database again for every item of the loop on line {f['loop']}."
        elif rule == "request-in-loop":
            severity = Severity.MEDIUM
            text = f"This sends a request for every item of the loop on line {f['loop']}, one after the other."
        elif rule == "import-cycle":
            circle = [*f["circle"], f["circle"][0]]
            text = (f"{len(f['files'])} files depend on each other in a circle, so none of them can be changed or tested "
                    f"alone. The shortest way round: {circle[0]} imports {', which imports '.join(circle[1:])}.")
        else:
            text = f"This file has {f['lines']:,} lines."
        result.issues.append(_issue("codemap", rule, rule, severity, f["file"], f["line"], text))
    return result


# --- Route table: which access checks apply to each web route ------------------------


def _parse_routes(data: Any, code: Path) -> Result:
    result = Result(unread=data["unread"], routes=[WebRoute(**r) for r in data["routes"]])
    for f in data["findings"]:
        if f["rule"] == "unguarded-router":
            severity = Severity.HIGH if f["writes"] else Severity.MEDIUM
            text = (f"The router registered here has no access check that Clarix can see, on it or on its routes, such as "
                    f"{f['path']}. The other routers next to it have one, such as {f['example']}.")
        else:
            severity = Severity.MEDIUM if f["method"] in ("GET", "HEAD", "OPTIONS", "*") else Severity.HIGH
            text = (f"{f['method'].replace('*', 'Any method on')} {f['path']} has no access check that Clarix can see. Most other "
                    f"routes in this file have one, such as {f['example']}.")
        result.issues.append(_issue("routes", f["rule"], "missing-access-check", severity, f["file"], f["line"], text))
    return result


# --- Design checks: whether the parts of the application fit together ----------------


def _parse_architecture(data: Any, code: Path) -> Result:
    result = Result(unread=data["unread"], unread_reasons=data["reasons"], design_review=DesignReview(**data["summary"]))
    for f in data["findings"]:
        text = design.describe(f)
        issue = _issue("architecture", f["rule"], f["rule"], text.severity, f["file"], f["line"], text.description, text.recommendation)
        result.issues.append(issue.model_copy(update={"design": text.design, "other_places": text.places}))
    return result


# --- AI code: what an application does with a model and its replies ------------------

_AI_CODE: dict[str, tuple[str, Severity, str]] = {
    "model-output-code": ("model-output-code", Severity.HIGH, "A reply of an AI model is run as code here. Whoever writes text that the model "
                          "reads can make it write code."),
    "model-output-shell": ("model-output-shell", Severity.HIGH, "A reply of an AI model decides which command runs here. Whoever writes text that "
                           "the model reads can make it run another one."),
    "model-output-sql": ("model-output-sql", Severity.HIGH, "A reply of an AI model becomes part of a database query here."),
    "model-output-html": ("model-output-html", Severity.HIGH, "A reply of an AI model is placed in a web page without escaping, so it can "
                          "contain a script."),
    "text-in-system-prompt": ("text-in-system-prompt", Severity.MEDIUM, "Text from a user or from outside is placed in the system prompt, where "
                              "the model takes it as an instruction."),
    "secret-in-prompt": ("secret-in-prompt", Severity.HIGH, "A password or key is sent to the AI model in a prompt. The model can repeat it to a user."),
    "tool-without-approval": ("tool-without-approval", Severity.MEDIUM, "The AI model can use this function to change, send or run something, and "
                              "Clarix sees no step in which a person approves it."),
    "model-decides": ("model-decides", Severity.MEDIUM, "A reply of an AI model changes a record here, and Clarix sees no person who checks it."),
    "unlimited-model-use": ("unlimited-model-use", Severity.LOW, "This request to an AI model has no limit on the length of the reply, and so on its cost. "
                            "Check the other requests in this file too."),
    "endless-model-loop": ("unlimited-model-use", Severity.MEDIUM, "This loop asks an AI model again and again, and has no limit on the number of times."),
    "unpinned-model": ("unpinned-model", Severity.LOW, "This downloads a model or dataset without a fixed version, so its owner can change what runs here."),
    "model-code-trusted": ("model-code-trusted", Severity.HIGH, "trust_remote_code=True runs program code that comes with the model or dataset."),
}


def _parse_ai_code(data: Any, code: Path) -> Result:
    unread = data["unread"]
    result = Result(unread=unread, unread_reasons=data["reasons"], ai_libraries=data["libraries"], detail=(
        f"{len(unread)} file{' was' if len(unread) == 1 else 's were'} not checked, because the checks for AI code read only Python "
        "that has no syntax errors") if unread else "")
    for f in data["findings"]:
        weakness, severity, text = _AI_CODE[f["rule"]]
        result.issues.append(_issue("ai-code", f["rule"], weakness, severity, f["file"], f["line"], text))
    return result


# --- registry ------------------------------------------------------------------

# The Docker image installs the scanners from these files, and Dependabot raises
# the versions in them, so that a new version is written down in no other place.
_PINS = "".join(f.read_text(encoding="utf-8") for f in sorted((Path(__file__).parent.parent / "data/scanners").glob("*/*"))
                if f.name in ("requirements.txt", "package.json", "Dockerfile"))


def _tested(scanner: str) -> str:
    return re.findall(rf'\b{scanner}(?:==|:v|": ")(\d[\d.]*)', _PINS)[0]


_JS_CODE = ("*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs", "*.vue")
_JS = (*_JS_CODE, "*.ejs", "*.hbs", "*.pug", "*.html")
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
        _parse_bandit, module="bandit", tested=_tested("bandit"), latest="pypi:bandit",
    ),
    Scanner(
        "njsscan", "njsscan", "LGPL-3.0", "JavaScript and TypeScript code patterns", _JS,
        ("sql-injection", "nosql-injection", "command-injection", "code-injection", "deserialization", "xss", "xxe",
         "path-traversal", "ssrf", "open-redirect", "tls-verification", "weak-crypto", "insecure-cookie"),
        {"*": "pipx install njsscan --include-deps"},
        lambda code, out: ["--json", "-o", str(out), str(code)],
        _parse_njsscan, tested=_tested("njsscan"), latest="pypi:njsscan",
    ),
    Scanner(
        "gitleaks", "Gitleaks", "MIT", "secret formats", (), ("secret",),
        {"darwin": "brew install gitleaks", "win32": "winget install Gitleaks.Gitleaks",
         "*": "brew install gitleaks (or download it from https://github.com/gitleaks/gitleaks/releases)"},
        lambda code, out: ["dir", str(code), "-f", "json", "-r", str(out), "--redact", "--no-banner",
                           "--ignore-gitleaks-allow", "--exit-code", "0"],
        _parse_gitleaks, ok_codes=(0,), tested=_tested("gitleaks"), latest="github:gitleaks/gitleaks",
    ),
    Scanner(
        "osv-scanner", "OSV-Scanner", "Apache-2.0", "known vulnerabilities in dependencies", _DEPENDENCY_FILES,
        ("vulnerable-dependency",),
        {"darwin": "brew install osv-scanner", "win32": "winget install Google.OSVScanner",
         "*": "brew install osv-scanner (or download it from https://github.com/google/osv-scanner/releases)"},
        lambda code, out: ["scan", "source", "-r", "--no-ignore", "--no-resolve", "--no-call-analysis=all",
                           "--format", "json", "--output-file", str(out), *_osv_offline(), str(code)],
        _parse_osv, ok_codes=(0, 1, 128), tested=_tested("osv-scanner"), latest="github:google/osv-scanner",
    ),
    Scanner(
        "checkov", "Checkov", "Apache-2.0", "infrastructure settings", _IAC, ("infrastructure",),
        {"*": "pipx install checkov"},
        lambda code, out: ["-d", str(code), "-o", "json", "--output-file-path", str(out.parent), "--compact",
                           "--skip-download", "--soft-fail", "--framework", *_IAC_FRAMEWORKS],
        _parse_checkov, ok_codes=(0,), tested=_tested("checkov"), latest="pypi:checkov",
    ),
    Scanner(
        "ruff", "Ruff", "MIT", "slow and complex Python code", ("*.py",), ("blocking-async", "complex-code"),
        {"*": "pip install ruff"},
        lambda code, out: ["check", "--isolated", "--no-cache", "--ignore-noqa", "--no-respect-gitignore", "--exit-zero",
                           "--select", ",".join(_RUFF_RULES), "--config", f"lint.mccabe.max-complexity={_MAX_COMPLEXITY}",
                           "--output-format", "json", "--output-file", str(out), str(code)],
        _parse_ruff, ok_codes=(0,), module="ruff", tested=_tested("ruff"), latest="pypi:ruff",
    ),
    Scanner(
        "oxlint", "Oxlint", "MIT", "slow and complex JavaScript and TypeScript code", _JS_CODE,
        ("await-in-loop", "repeated-copy", "repeated-render", "complex-code"),
        {"*": "npm install -g oxlint"},
        _oxlint_arguments, _parse_oxlint, prints_report=True, tested=_tested("oxlint"), latest="npm:oxlint",
    ),
    Scanner(
        "codemap", "Code map", "MIT", "dependencies between files, and queries in loops",
        ("*.py", *_JS_CODE), ("query-in-loop", "request-in-loop", "import-cycle", "large-file"),
        {"*": "included"},
        lambda code, out: [str(code), str(out)],
        _parse_codemap, ok_codes=(0,), script="codemap.py",
    ),
    Scanner(
        "routes", "Route table", "MIT", "access checks on web routes", ("*.py", "*.js", "*.ts", "*.mjs", "*.cjs"),
        ("missing-access-check",), {"*": "included"},
        lambda code, out: [str(code), str(out)],
        _parse_routes, ok_codes=(0,), script="routes.py",
    ),
    Scanner(
        "architecture", "Design checks", "MIT", "the structure of the application", ("*.py", *_JS_CODE),
        ("wrong-way-dependency", "part-circle", "hub-file", "skipped-layer", "scattered-settings"), {"*": "included"},
        lambda code, out: [str(code), str(out)],
        _parse_architecture, ok_codes=(0,), script="architecture.py",
    ),
    Scanner(
        "ai-code", "AI code checks", "MIT", "how the application uses AI models", ("*.py", *_JS_CODE, *OTHER_MANIFESTS),
        tuple(dict.fromkeys(weakness for weakness, _, _ in _AI_CODE.values())), {"*": "included"},
        lambda code, out: [str(code), str(out)],
        _parse_ai_code, ok_codes=(0,), script="ai_app_checks.py",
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
    selection = Selection(repo)
    excluded = pathspec.PathSpec.from_lines("gitwildmatch", exclude)
    copied = []
    for root, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (Path(root) / d).is_symlink()]
        for name in names:
            source = Path(root) / name
            relative = source.relative_to(repo).as_posix()
            if name.lower() in _SCANNER_SETTINGS or excluded.match_file(relative):
                continue
            if selection.ignores(relative):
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
                        target.write_bytes(_JS_IGNORE.sub(rb"\1\g<3>\g<4>3\2", text))
            except OSError:
                continue
            copied.append(relative)
    # Without this file semgrep, which njsscan uses, skips folders such as tests/.
    (code / ".semgrepignore").touch()
    return copied


def installed_version(scanner: Scanner) -> str | None:
    """None when it is not installed, empty when it does not say."""
    if not (command := scanner.command()):
        return None
    with tempfile.TemporaryDirectory(prefix="clarix-") as work:
        try:
            return _version(command, Path(work), 30, None)
        except (ProcessError, OSError):
            return ""


def _version(command: list[str], work: Path, timeout: float, cancel: threading.Event | None) -> str:
    """The version that ran, as evidence for an auditor. Empty when the scanner does not say."""
    execute([*command, "--version"], work, min(timeout, 60), cancel)
    found = re.search(r"\d+\.\d+(\.\d+)?", (work / "log.txt").read_text(encoding="utf-8", errors="replace"))
    return found[0] if found else ""


def _run_one(scanner: Scanner, files: list[str], code: Path, work: Path, timeout: float,
             cancel: threading.Event | None) -> tuple[ScannerRun, Result]:
    run = ScannerRun(id=scanner.id, name=scanner.name, status="completed")
    if scanner.files and not any(pathspec.PathSpec.from_lines("gitwildmatch", scanner.files).match_files(files)):
        run.status = "not_applicable"
        return run, Result()
    command = scanner.command()
    if not command:
        run.status, run.detail = "missing", f"not installed, so {scanner.covers} were not checked with it"
        return run, Result()
    work.mkdir()
    report = work / ("results_json.json" if scanner.id == "checkov" else "report.json")
    try:
        run.version = _version(command, work, timeout, cancel)
        code_returned = execute([*command, *scanner.arguments(code, report)], work, timeout, cancel,
                                output=report if scanner.prints_report else None)
        if code_returned not in scanner.ok_codes:
            raise ProcessError(f"exit code {code_returned}")
        if code_returned == 128 or not report.exists():
            if scanner.id == "osv-scanner":  # it found no package it knows
                return run, Result()
            raise ProcessError("it wrote no report")
        result = scanner.parse(json.loads(report.read_text(encoding="utf-8") or "null"), code)
    except Cancelled:
        run.status, run.detail = "failed", "cancelled"
        return run, Result()
    except ProcessError as e:
        run.status, run.detail = "failed", str(e)
    except OSError as e:
        run.status, run.detail = "failed", f"it could not be started ({type(e).__name__})"
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        run.status, run.detail = "failed", "its report could not be read"
    else:
        run.findings = len(result.issues)
        if result.unread:
            run.status = "partial"
            run.detail = result.detail or f"{len(result.unread)} file{'' if len(result.unread) == 1 else 's'} could not be parsed"
            run.unread_files, run.unread_reasons = result.unread, result.unread_reasons
        return run, result
    output = (work / "log.txt").read_text(encoding="utf-8", errors="replace") if (work / "log.txt").exists() else ""
    log.warning("%s: %s: %s", scanner.id, run.detail, output[-2000:])
    return run, Result()


@dataclass
class ScannerResults:
    runs: list[ScannerRun] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    files: set[str] = field(default_factory=set)  # that were given to the scanners
    code_map: CodeMap | None = None
    uses: dict[str, list[str]] = field(default_factory=dict)
    routes: list[WebRoute] = field(default_factory=list)
    design_review: DesignReview | None = None
    ai_libraries: list[str] = field(default_factory=list)


def run_scanners(
    repo_path: str, scanners: Sequence[Scanner], *, max_file_size_kb: int, timeout: float,
    exclude: Sequence[str] = (), work_dir: Path | None = None, cancel: threading.Event | None = None,
    on_progress: Callable[[str, int, int], None] | None = None,
) -> ScannerResults:
    """Run the scanners side by side. A scanner that fails never fails the scan."""
    if not scanners:
        return ScannerResults()
    with tempfile.TemporaryDirectory(prefix="clarix_scan_", dir=work_dir, ignore_cleanup_errors=True) as temp:
        base = Path(temp).resolve()
        code = base / "code"
        code.mkdir()
        files = _copy_code(Path(repo_path).resolve(), code, max_file_size_kb, exclude)
        results: dict[str, tuple[ScannerRun, Result]] = {}
        if on_progress:
            on_progress("Running scanners", 0, len(scanners))
        with ThreadPoolExecutor(max_workers=len(scanners)) as pool:
            futures = {pool.submit(_run_one, s, files, code, base / s.id, timeout, cancel): s for s in scanners}
            for done, future in enumerate(as_completed(futures), 1):
                results[futures[future].id] = future.result()
                if on_progress:
                    on_progress(f"Running scanners: {futures[future].name} is done", done, len(scanners))
    return ScannerResults(
        runs=[results[s.id][0] for s in scanners],
        issues=[issue for s in scanners for issue in results[s.id][1].issues],
        files=set(files),
        code_map=next((r.code_map for _, r in results.values() if r.code_map), None),
        uses=next((r.uses for _, r in results.values() if r.uses), {}),
        routes=[route for _, r in results.values() for route in r.routes],
        design_review=next((r.design_review for _, r in results.values() if r.design_review), None),
        ai_libraries=[name for _, r in results.values() for name in r.ai_libraries],
    )
