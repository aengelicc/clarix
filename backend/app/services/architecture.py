"""Checks whether the parts of an application depend on each other in a way that makes sense.

It holds an application to the pattern that most of its own code follows, not
to a textbook. Folders that import each other are common in sound code, so
only the few places that break a clear pattern are reported.

Runs as a program of its own (`python architecture.py CODE_FOLDER REPORT_FILE`),
like `codemap.py`, because it parses untrusted code. It must use nothing but
the standard library and its neighbors. It reads the code and never runs it.
"""
import ast
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from app.services import codemap, routes
else:  # as a program
    sys.path.append(str(Path(__file__).parent))  # last, so that nothing here hides the standard library
    import codemap
    import routes

# Small applications need no layers.
_MIN_FILES = 15
_MAX_PER_CHECK = 10
_MAX_PLACES = 10

# Code that is not part of the running application, or is expected to reach everywhere.
_ASIDE = re.compile(r"(^|/)(migrations?|alembic|versions|examples?|docs?|scripts?|tools|bin|vendor|third_party|node_modules)/"
                    r"|(^|/)(setup|manage|conftest|noxfile)\.py$|\.config\.[cm]?[jt]s$|\.d\.ts$")

# --- directions between folders -----------------------------------------------------

_CLEAR = 4  # times as many imports one way as the other
_MIN_USUAL = 8
_MAX_AGAINST = 3


def _siblings(a: str, b: str) -> tuple[str, str] | None:
    """The two neighboring folders that an import crosses, or None when one of the files is not in such a folder."""
    left, right = a.split("/"), b.split("/")
    n = 0
    while n < min(len(left), len(right)) - 1 and left[n] == right[n]:
        n += 1
    if n >= len(left) - 1 or n >= len(right) - 1:
        return None
    return "/".join(left[: n + 1]), "/".join(right[: n + 1])


# What every part may share, when the file does not depend on the rest of its own folder.
_SHARED = re.compile(r"(^|/)_?(exceptions?|errors?|types?|typing|constants?|enums?|protocols?|interfaces?|version)\.(py|[cm]?[jt]s)$")

_REASON = re.compile(
    r"standard library|stand-?alone|on purpose|deliberate|intentional|by design|program of its own|"
    r"(circular|cyclic) (import|dependenc)|import (cycle|circle|loop)", re.IGNORECASE)


def _comments(text: str, line: int) -> list[str]:
    """The comment at the end of a line and those right above it."""
    rows = text.splitlines()
    found = []
    if m := re.search(r"(?:\s#|\s//)\s*(.+)$", rows[line - 1] if line <= len(rows) else ""):
        found.append(m[1])
    above = []
    n = line - 2
    while n >= 0 and (m := re.match(r"\s*(?:#|//|/?\*+)\s*(.*?)(?:\*/)?\s*$", rows[n])):
        above.append(m[1])
        n -= 1
    return [*found, " ".join(reversed(above))]


def _header(text: str, tree: ast.Module | None) -> str:
    if tree is not None:
        return ast.get_docstring(tree) or ""
    m = re.match(r"\s*(/\*.*?\*/|(?://[^\n]*\n)+)", text, re.DOTALL)
    return re.sub(r"(?m)^\s*(//|/?\*+/?)\s?", "", m[1]) if m else ""


def _stated_reason(p: codemap.Project, file: str, target: str, line: int) -> dict | None:
    """A sentence in the code that explains why the import is the way it is."""
    for source, texts in ((file, _comments(p.texts[file], line)), (target, [_header(p.texts[target], p.trees.get(target))])):
        for text in texts:
            for sentence in re.split(r"(?<=[.!?])\s+", " ".join(text.split())):
                if _REASON.search(sentence):
                    return {"file": source, "text": sentence[:300]}
    return None


def _directions(p: codemap.Project, links: dict[tuple[str, str], codemap.Link]) -> list[dict]:
    pairs: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    uses: dict[str, set[str]] = defaultdict(set)
    for file, target in links:
        uses[file].add(target)
    for file, target in links:
        parts = _siblings(file, target)
        if parts and not (_SHARED.search(target) and not any(t.startswith(f"{parts[1]}/") for t in uses[target])):
            pairs[parts].append((file, target))
    usual: dict[tuple[str, str], int] = {}
    wrong: dict[tuple[str, str], list[dict]] = defaultdict(list)  # by the file that has the import, and its folder
    for (a, b), against in sorted(pairs.items()):
        normal = pairs.get((b, a), [])
        if len(against) > _MAX_AGAINST or len(normal) < max(_MIN_USUAL, _CLEAR * len(against)):
            usual[a, b] = len(against)
            continue
        for file, target in against:
            link = links[file, target]
            wrong[file, a].append({
                "file": target, "line": link.line, "names": link.names[:6], "part": b, "usual": len(normal),
                "reason": _stated_reason(p, file, target, link.line),
            })
    findings = []
    for (file, part), imports in wrong.items():
        imports.sort(key=lambda i: i["line"])
        findings.append({
            "rule": "wrong-way-dependency", "file": file, "line": imports[0]["line"], "part": part, "imports": imports,
            "reason": imports[0]["reason"] if all(i["reason"] for i in imports) else None,
        })
    findings.sort(key=lambda f: (bool(f["reason"]), -max(i["usual"] for i in f["imports"]), f["file"]))
    return findings + _circles(usual, pairs)


def _circles(uses: dict[tuple[str, str], int], pairs: dict[tuple[str, str], list[tuple[str, str]]]) -> list[dict]:
    """Neighboring folders that use each other in a circle, leaving out the few imports reported above."""
    edges: dict[str, set[str]] = defaultdict(set)
    for (a, b), n in uses.items():
        if n >= 4:  # a circle that rests on a few imports is not worth a redesign
            edges[a].add(b)
            edges[b] |= set()
    findings = []
    for group in codemap._groups(edges):
        circle = codemap._shortest_circle(group, edges)
        steps = list(zip(circle, [*circle[1:], circle[0]], strict=True))
        weakest = min(steps, key=lambda s: uses[s])
        first = min(pairs[weakest])
        findings.append({
            "rule": "part-circle", "file": first[0], "line": None, "parts": group,
            "steps": [{"from": a, "to": b, "imports": uses[a, b]} for a, b in steps],
            "weakest": {"from": weakest[0], "to": weakest[1], "files": sorted({f for f, _ in pairs[weakest]})[:_MAX_PLACES]},
        })
    return findings


# --- one file that everything goes through -------------------------------------------


def _hubs(p: codemap.Project, app: list[str], links: dict[tuple[str, str], codemap.Link]) -> list[dict]:
    used_by, uses = Counter(t for _, t in links), Counter(f for f, _ in links)
    enough = max(15, len(app) // 20)
    return [{"rule": "hub-file", "file": f, "line": None, "used_by": used_by[f], "uses": uses[f], "lines": p.lines[f]}
            for f in sorted(app, key=lambda f: -used_by[f] * uses[f])
            if used_by[f] >= enough and uses[f] >= 15 and Path(f).stem not in ("__init__", "index")]


# --- settings that are read all over the code -----------------------------------------

_ENVIRONMENT = re.compile(r"""\bos\.(?:environ(?:\.get\(|\[[^\]]+\](?!\s*=[^=]))|getenv\()|\bprocess\.env\b(?!\.NODE_ENV)|\bimport\.meta\.env\.VITE_""")
_SETTINGS_FILE = re.compile(r"(^|/)(settings|config|configuration|env|environment|conf|constants)(/[^/]+)?\.(py|[cm]?[jt]s)$")


def _settings(p: codemap.Project, app: list[str]) -> list[dict]:
    reads: dict[str, list[int]] = {}
    for file in app:
        numbers = [n for n, row in enumerate(p.texts[file].splitlines(), 1)
                   if _ENVIRONMENT.search(row) and not row.lstrip().startswith(("#", "//", "*"))]
        if numbers:
            reads[file] = numbers
    homes = {f: len(n) for f, n in reads.items() if _SETTINGS_FILE.search(f)}
    homes |= {f: 99 for f in app if _SETTINGS_FILE.search(f) and "BaseSettings" in p.texts[f]}
    if not homes:
        return []
    home = max(sorted(homes), key=lambda f: homes[f])
    # Another service in the same repository has settings of its own.
    root = home.split("/")[0] if "/" in home else ""
    others = [f for f in sorted(reads) if not _SETTINGS_FILE.search(f) and (not root or f.startswith(f"{root}/"))]
    if homes[home] < 3 or len(others) < 5:
        return []
    return [{"rule": "scattered-settings", "file": home, "line": None, "files": len(others),
             "places": [{"file": f, "line": reads[f][0]} for f in others]}]


# --- web routes that go past the layer below ---------------------------------------------


def _queries(node: ast.AST) -> list[int]:
    return sorted(n.lineno for n in ast.walk(node) if isinstance(n, ast.Call) and codemap._remote_call(n) == "query")


def _skipped_layer(p: codemap.Project, table: list[dict], links: dict[tuple[str, str], codemap.Link]) -> list[dict]:
    """Route functions with queries of their own, in an application where most of them leave that to other files."""
    handlers = {(r["file"], r["handler"].split(".")[0]) for r in table if r["handler"] and r["file"] in p.trees}
    files = {file for file, _ in handlers}
    data = {f for f, tree in p.trees.items() if f not in files and _queries(tree)}
    direct: dict[str, list[tuple[str, int]]] = defaultdict(list)
    through = 0
    for file in sorted(files):
        below = {name for (f, t), link in links.items() if f == file and t in data
                 for name in [*link.names, Path(t).stem]}
        for node in p.trees[file].body:
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) or (file, node.name) not in handlers:
                continue
            if lines := _queries(node):
                direct[file].append((node.name, lines[0]))
            elif below & {n.id for part in node.body for n in ast.walk(part) if isinstance(n, ast.Name)}:
                through += 1
    count = sum(map(len, direct.values()))
    if through < 8 or through < _CLEAR * count:
        return []
    return [{"rule": "skipped-layer", "file": file, "line": found[0][1], "through": through, "direct": count,
             "example": Counter(t for f, t in links if f in files and t in data).most_common(1)[0][0],
             "places": [{"name": name, "line": line} for name, line in found]} for file, found in direct.items()]


# --- all of it -----------------------------------------------------------------------------


def build(code: Path) -> dict:
    p = codemap.read(code)
    app = [f for f in sorted(p.texts) if not codemap.TEST_CODE.search(f) and not _ASIDE.search(f)]
    findings: list[dict] = []
    left_out = 0
    if len(app) >= _MIN_FILES:
        inside = set(app)
        links = {key: link for key, link in p.links.items() if inside.issuperset(key)}
        checks = [_directions(p, links), _hubs(p, app, links), _settings(p, app),
                  _skipped_layer(p, routes.build(code)["routes"], links)]
        for found in checks:
            kept: Counter[str] = Counter()
            for f in found:
                kept[f["rule"]] += 1
                if kept[f["rule"]] <= _MAX_PER_CHECK:
                    findings.append(f)
                else:
                    left_out += 1
    return {
        "findings": findings, "unread": p.unread, "reasons": p.reasons,
        "summary": {"files": len(app), "judged": len(app) >= _MIN_FILES, "links": len(p.links), "missed": p.missed, "left_out": left_out},
    }


if __name__ == "__main__":
    if sys.argv[1:] == ["--version"]:
        print("1.0")
    else:
        Path(sys.argv[2]).write_text(json.dumps(build(Path(sys.argv[1]))), encoding="utf-8")
