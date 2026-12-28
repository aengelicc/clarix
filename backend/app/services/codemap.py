"""Maps how the files of a repository depend on each other, and finds queries in loops.

Runs as a program of its own (`python codemap.py CODE_FOLDER REPORT_FILE`),
because parsing untrusted code can exhaust memory or crash the interpreter.
It must therefore use nothing but the standard library. It reads the code and
never runs it.

Python is parsed. JavaScript and TypeScript imports are found by pattern.
"""
import ast
import json
import os
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

JS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue")
LARGE_FILE_LINES = 1500
_MAX_FOLDERS = 12

TEST_CODE = re.compile(
    r"(^|/)(tests?|testing|__tests__|spec|specs|e2e|fixtures|benchmarks?)/|(^|/)(test_[^/]*|conftest)\.py$"
    r"|_test\.py$|\.(test|spec|stories)\.[cm]?[jt]sx?$"
)

_JS_IMPORT = re.compile(
    r"""^\s*(?:import|export)\s+(type\s+)?(?:[^'"`;]{0,2000}?\sfrom\s*)?['"]([^'"\n]+)['"]"""
    r"""|\b(?:require|import)\(\s*['"]([^'"\n]+)['"]\s*\)""",
    re.MULTILINE,
)

# --- imports -------------------------------------------------------------------


def _is_type_checking(test: ast.expr) -> bool:
    return isinstance(test, ast.Name | ast.Attribute) and ast.unparse(test).endswith("TYPE_CHECKING")


def _python_imports(tree: ast.Module) -> Iterator[tuple[int, str, list[str], bool, int]]:
    """(level, module, names, runs when the file is loaded, line) for each import."""
    stack: list[tuple[ast.AST, bool]] = [(tree, True)]
    while stack:
        node, on_load = stack.pop()
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield 0, alias.name, [], on_load, node.lineno
        elif isinstance(node, ast.ImportFrom):
            yield node.level, node.module or "", [a.name for a in node.names], on_load, node.lineno
        elif isinstance(node, ast.If) and _is_type_checking(node.test):
            stack += [(child, on_load) for child in node.orelse]
        else:
            inside = on_load and not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda)
            stack += [(child, inside) for child in ast.iter_child_nodes(node)]


class _Resolver:
    def __init__(self, files: set[str]):
        self.files = files
        self.folders = {str(p) for f in files for p in Path(f).parents}
        self._known: set[str] | None = None  # "folder/module" for each module and package

    def _module(self, base: Path, parts: list[str]) -> str | None:
        path = base.joinpath(*parts)
        for candidate in (f"{path.as_posix()}.py", (path / "__init__.py").as_posix()):
            if candidate in self.files:
                return candidate
        return None

    def python(self, file: str, level: int, module: str, names: list[str]) -> set[str]:
        parts = module.split(".") if module else []
        folder = Path(file).parent
        if level:
            bases = [folder.parents[level - 2] if level > 1 and level - 2 < len(folder.parents) else folder]
        elif parts[0] in sys.stdlib_module_names:
            return set()
        else:
            # Absolute imports start at a folder that is not itself a package.
            folders = [folder, *folder.parents]
            packages = [p for p in folders if (p / "__init__.py").as_posix() in self.files]
            # The outermost package can also be the folder that a project runs from.
            bases = [p for p in folders if p not in packages] + packages[-1:]
        for base in bases:
            # "from package import name" can name a file or something defined in the package.
            found = {f for n in names if (f := self._module(base, [*parts, n]))}
            rest = len(names) - len(found)
            if (rest or not names) and (whole := self._module(base, parts)):
                found.add(whole)
            if found:
                return found
        return set()

    def is_missed(self, module: str) -> bool:
        """Whether an absolute import that was not found names code of this project after all."""
        top, _, rest = module.partition(".")
        if not rest or top in sys.stdlib_module_names:
            return False
        if self._known is None:
            paths = {p for f in self.files if f.endswith(".py") for p in [Path(f).with_suffix(""), *Path(f).parents]}
            self._known = {"/".join(p.parts[-2:]) for p in paths}
        return f"{top}/{rest.split('.')[0]}" in self._known

    def javascript(self, file: str, spec: str) -> str | None:
        if spec.startswith("."):
            bases = [Path(os.path.normpath(Path(file).parent / spec))]
        elif spec.startswith(("@/", "~/")):  # the usual aliases for the source folder
            bases = [p / s / spec[2:] for p in Path(file).parents for s in ("src", "")]
        else:
            return None  # a package
        for base in bases:
            path = base.as_posix()
            stem = path.rsplit(".", 1)[0] if path.endswith((".js", ".jsx", ".mjs", ".cjs")) else path
            for candidate in (path, *(s + e for s in (path, stem) for e in JS_SUFFIXES),
                              *(f"{path}/index{e}" for e in JS_SUFFIXES)):
                if candidate in self.files:
                    return candidate
        return None


# --- queries and requests in loops ----------------------------------------------

_DATABASE = re.compile(r"(cursor|cur|conn|connection|db|database|session|engine|transaction|tx)$", re.IGNORECASE)
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
# These fetch or change many rows at once, or do not run a query.
_BULK = {"bulk_create", "bulk_update", "in_bulk", "none", "using", "db_manager"}
_BATCHES = re.compile(r"batch|chunk|page|window", re.IGNORECASE)

_Names = frozenset[str]


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _chain(node: ast.expr) -> list[str]:
    """The names in a.b(...).c, from left to right."""
    names: list[str] = []
    while True:
        if isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
            node = node.value
        else:
            if isinstance(node, ast.Name):
                names.append(node.id)
            return names[::-1]


def _remote_call(call: ast.Call) -> str | None:
    """ "query" or "request" when this call goes to a database or another server."""
    chain = _chain(call)
    if not chain or not isinstance(call.func, ast.Attribute):
        return "request" if chain == ["urlopen"] else None
    method, receiver = chain[-1], chain[-2] if len(chain) > 1 else ""
    if "objects" in chain[:-1]:
        return None if _BULK & set(chain) else "query"
    if method in ("execute", "scalar", "scalars") and _DATABASE.search(receiver):
        return "query"
    if "session" in chain[:-1]:  # SQLAlchemy: session.query(...) or session.get(Model, id)
        by_id = method == "get" and bool(call.args) and isinstance(call.args[0], ast.Name) and call.args[0].id[:1].isupper()
        if "query" in chain or by_id:
            return "query"
    if method in _HTTP_METHODS and receiver in ("requests", "httpx", "session"):
        return "request"
    return "request" if method == "urlopen" else None


def _goes_item_by_item(iterable: ast.expr) -> bool:
    """False for loops over a few fixed values, and over batches."""
    if isinstance(iterable, ast.Tuple | ast.List | ast.Set | ast.Constant):
        return False
    if isinstance(iterable, ast.Call):
        chain = _chain(iterable)
        if chain[-1:] == ["range"]:
            return len(iterable.args) < 3  # a step means batches
        return not (chain and _BATCHES.search(chain[-1]))
    return True


class _Loops(ast.NodeVisitor):
    """Finds calls to a database or server that depend on the item of a loop.

    A call that does not depend on it is a retry, or one that could simply be
    moved, so only calls made for each item are reported.
    """

    def __init__(self) -> None:
        self.found: dict[int, tuple[str, int]] = {}  # line of the call to (kind, line of the loop)
        self.items: _Names = frozenset()
        self.loop_line = 0

    def _scope(self, node: ast.AST) -> None:
        saved, self.items = self.items, frozenset()
        self.generic_visit(node)
        self.items = saved

    visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = visit_ClassDef = _scope

    def _inside(self, target: ast.expr, iterable: ast.expr, line: int, body: list[ast.AST]) -> None:
        saved = self.items, self.loop_line
        if _goes_item_by_item(iterable):
            items = set(self.items) | _names(target)
            assignments = [n for part in body for n in ast.walk(part) if isinstance(n, ast.Assign)]
            for _ in range(3):  # values made from the item, and values made from those
                for a in assignments:
                    if _names(a.value) & items:
                        items |= {n.id for t in a.targets for n in ast.walk(t) if isinstance(n, ast.Name)}
            self.items, self.loop_line = frozenset(items), line
        for part in body:
            self.visit(part)
        self.items, self.loop_line = saved

    def _for(self, node: ast.For | ast.AsyncFor) -> None:
        self.visit(node.iter)
        self._inside(node.target, node.iter, node.lineno, list(node.body))
        for part in node.orelse:
            self.visit(part)

    visit_For = visit_AsyncFor = _for

    def _comprehension(self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp) -> None:
        first = node.generators[0]
        self.visit(first.iter)
        body: list[ast.AST] = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
        self._inside(first.target, first.iter, node.lineno, body)

    visit_ListComp = visit_SetComp = visit_GeneratorExp = visit_DictComp = _comprehension

    def visit_Call(self, node: ast.Call) -> None:
        if self.items and _names(node) & self.items:
            kind = _remote_call(node)
            # "for statement in statements: cursor.execute(statement)" has no better form.
            given = kind == "query" and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in self.items
            if kind and not given:
                self.found.setdefault(node.lineno, (kind, self.loop_line))
        self.generic_visit(node)


# --- the map ---------------------------------------------------------------------


def _groups(edges: dict[str, set[str]]) -> list[list[str]]:
    """Files that can all reach each other through imports (Tarjan's algorithm, without recursion)."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    groups = []
    for root in sorted(edges):
        if root in index:
            continue
        work = [(root, iter(sorted(edges[root])))]
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        while work:
            node, following = work[-1]
            for target in following:
                if target not in index:
                    index[target] = low[target] = len(index)
                    stack.append(target)
                    on_stack.add(target)
                    work.append((target, iter(sorted(edges.get(target, ())))))
                    break
                if target in on_stack:
                    low[node] = min(low[node], index[target])
            else:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == index[node]:
                    group: list[str] = []
                    while not group or group[-1] != node:
                        group.append(stack.pop())
                        on_stack.discard(group[-1])
                    if len(group) > 1:
                        groups.append(sorted(group))
    return sorted(groups, key=lambda g: (-len(g), g))


def _shortest_circle(group: list[str], edges: dict[str, set[str]]) -> list[str]:
    """The shortest way from the first file that lies on one back to itself."""
    members, start = set(group), group[0]
    came_from: dict[str, str] = {}
    queue = [start]
    for node in queue:
        for target in sorted(edges[node] & members):
            if target == start:
                path = [node]
                while path[-1] != start:
                    path.append(came_from[path[-1]])
                return path[::-1]
            if target not in came_from:
                came_from[target] = node
                queue.append(target)
    return group


def _folders(files: dict[str, int], edges: dict[str, set[str]]) -> list[dict]:
    """The parts of the project and how often each uses the others. Large folders are split."""
    parts = {"": set(files)}
    while len(parts) < _MAX_FOLDERS:
        for name in sorted(parts, key=lambda n: -len(parts[n])):
            split: dict[str, set[str]] = defaultdict(set)
            for f in parts[name]:
                rest = f[len(name) + 1:] if name else f
                split[f"{name}/{rest.split('/')[0]}".lstrip("/") if "/" in rest else name].add(f)
            if set(split) != {name} and (not name or len(parts[name]) > len(files) / 4):
                del parts[name]
                parts.update(split)
                break
        else:
            break
    names = {f: name for name, members in parts.items() for f in members}
    uses: dict[str, Counter[str]] = defaultdict(Counter)
    for f, targets in edges.items():
        for target in targets:
            if names[f] != names[target]:
                uses[names[f]][names[target] or "."] += 1
    return [
        {"name": name or ".", "files": len(members), "lines": sum(files[f] for f in members),
         "uses": dict(uses[name].most_common())}
        for name, members in sorted(parts.items(), key=lambda p: (-len(p[1]), p[0])) if members
    ]


@dataclass
class Link:
    """The first import of one file by another that is not only about types."""
    line: int
    names: list[str]


@dataclass
class Project:
    texts: dict[str, str] = field(default_factory=dict)
    lines: dict[str, int] = field(default_factory=dict)
    trees: dict[str, ast.Module] = field(default_factory=dict)
    edges: dict[str, set[str]] = field(default_factory=dict)  # a file to the files it imports
    on_load: dict[str, set[str]] = field(default_factory=dict)  # only imports that run when the file is loaded
    links: dict[tuple[str, str], Link] = field(default_factory=dict)
    missed: int = 0  # imports of the project's own code that could not be followed
    unread: list[str] = field(default_factory=list)
    reasons: dict[str, str] = field(default_factory=dict)


def _add_link(project: Project, file: str, target: str, line: int, names: list[str]) -> None:
    link = project.links.setdefault((file, target), Link(line, []))
    link.line = min(link.line, line)
    link.names += [n for n in names if n not in link.names and n != "*"]


def _js_names(statement: str) -> list[str]:
    """What `import a, { b as c } from` takes from the other file."""
    clause = re.match(r"\s*(?:import|export)\s+(.*?)\s+from\b", statement, re.DOTALL)
    parts = re.split(r"[{},]", clause[1]) if clause else []
    return [words[0] for part in parts if (words := part.split()) and words[0] not in ("*", "type")]


def read(code: Path) -> Project:
    """The Python and JavaScript/TypeScript files, and how they import each other."""
    p = Project()
    for root, _, names in os.walk(code):
        for name in names:
            path = Path(root) / name
            if not name.endswith((".py", *JS_SUFFIXES)):
                continue
            text = path.read_text(encoding="utf-8-sig", errors="replace")
            count = text.count("\n") + 1
            if ".min." in name or len(text) / count > 400:
                continue  # generated
            relative = path.relative_to(code).as_posix()
            p.texts[relative], p.lines[relative] = text, count

    resolver = _Resolver(set(p.texts))
    p.edges = {f: set() for f in p.texts}
    p.on_load = {f: set() for f in p.texts}
    for file, text in sorted(p.texts.items()):
        if file.endswith(".py"):
            try:
                tree = ast.parse(text)
                imports = list(_python_imports(tree))
            except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
                p.unread.append(file)
                if isinstance(e, SyntaxError) and e.lineno:
                    p.reasons[file] = f"line {e.lineno}: {e.msg}"
                continue
            p.trees[file] = tree
            for level, module, names, now, line in imports:
                found = resolver.python(file, level, module, names)
                if not found and not level and resolver.is_missed(module):
                    p.missed += 1
                for target in found - {file}:
                    p.edges[file].add(target)
                    _add_link(p, file, target, line, names)
                    if now:
                        p.on_load[file].add(target)
        else:
            for m in _JS_IMPORT.finditer(text):
                spec = m[2] or m[3]
                imported = resolver.javascript(file, spec)
                if not imported and spec.startswith((".", "@/", "~/")) and Path(spec).suffix in ("", *JS_SUFFIXES):
                    p.missed += 1
                if imported and imported != file:
                    p.edges[file].add(imported)
                    if not m[1]:
                        _add_link(p, file, imported, text.count("\n", 0, m.start(2) if m[2] else m.start(3)) + 1, _js_names(m[0]))
                    if m[2] and not m[1]:
                        p.on_load[file].add(imported)
    return p


def build(code: Path) -> dict:
    p = read(code)
    findings: list[dict] = []
    unread, reasons = list(p.unread), dict(p.reasons)
    for file, tree in p.trees.items():
        loops = _Loops()
        if not TEST_CODE.search(file):
            try:
                loops.visit(tree)
            except RecursionError:
                unread.append(file)
        findings += [{"rule": f"{kind}-in-loop", "file": file, "line": line, "loop": loop}
                     for line, (kind, loop) in sorted(loops.found.items())]
    for group in _groups(p.on_load):
        findings.append({"rule": "import-cycle", "file": group[0], "line": None, "files": group,
                         "circle": _shortest_circle(group, p.on_load)})
    for file, count in sorted(p.lines.items(), key=lambda item: -item[1]):
        if count >= LARGE_FILE_LINES and not TEST_CODE.search(file):
            findings.append({"rule": "large-file", "file": file, "line": None, "lines": count})

    used_by = Counter(t for targets in p.edges.values() for t in targets)
    return {
        "map": {
            "files": len(p.texts), "lines": sum(p.lines.values()), "links": sum(map(len, p.edges.values())),
            "folders": _folders(p.lines, p.edges),
            "most_used": [{"file": f, "used_by": n, "uses": len(p.edges[f])} for f, n in used_by.most_common(10)],
            "circles": sum(f["rule"] == "import-cycle" for f in findings),
        },
        "uses": {f: sorted(targets) for f, targets in sorted(p.edges.items()) if targets},
        "findings": findings,
        "unread": unread,
        "reasons": reasons,
    }


if __name__ == "__main__":
    if sys.argv[1:] == ["--version"]:
        print("1.0")
    else:
        Path(sys.argv[2]).write_text(json.dumps(build(Path(sys.argv[1]))), encoding="utf-8")
