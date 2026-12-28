"""Lists the web routes of a repository, with the access checks that apply to each one.

A check can stand on the route, on its router, or where the router is
registered, which is often another file. This follows FastAPI, Flask, Django
and Express code through its imports. What the code does not settle is
"unknown", and never "open".

Runs as a program of its own (`python routes.py CODE_FOLDER REPORT_FILE`), like
`codemap.py`, because it parses untrusted code. It must use nothing but the
standard library and `codemap`. It reads the code and never runs it.
"""
import ast
import json
import os
import re
import sys
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from app.services import codemap
else:  # as a program, or as part of one
    sys.path.append(str(Path(__file__).parent))  # last, so that nothing here hides the standard library
    import codemap

Key = tuple[str, str]  # a file, and a name in it

_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_MAX_DEPTH = 6  # of routers in routers, and of names that lead to other names
_MAX_PLACES = 20  # where one router is registered

# --- what looks like an access check ----------------------------------------------

_CHECK_WORDS = {
    "auth", "authn", "authz", "authenticate", "authenticated", "authentication", "authorize", "authorized", "authorization",
    "authorise", "authorised", "login", "logged", "permission", "permissions", "role", "roles", "admin", "superuser", "staff",
    "jwt", "bearer", "guard", "protect", "protected", "acl", "rbac", "scope", "scopes", "security", "principal", "oauth",
}
_VERBS = {"require", "required", "requires", "ensure", "verify", "verified", "check", "current", "active", "validate", "is", "has"}
_OBJECTS = {"user", "token", "session", "access", "key", "owner", "account", "member"}
# "login_rate_limit", "get_auth_service" and "authRoutes" let everyone through.
_NOT_CHECKS = {
    "optional", "maybe", "rate", "limit", "limiter", "throttle", "service", "repository", "repo", "client", "settings",
    "config", "provider", "manager", "db", "database", "logger", "route", "routes", "router", "routers", "controller",
    "exempt", "not", "anonymous", "any",
}
_REFUSALS = {"unauthorized", "unauthorised", "forbidden", "unauthenticated", "denied", "credentials", "permission", "authentication"}

# Routes that people must reach before they are signed in, and those that say nothing.
_PUBLIC = re.compile(
    r"(^|[/_-])(log-?(in|out)|sign-?(in|up|out)|register|registration|health\w*|live(ness|z)?|ready|readiness|readyz|ping|"
    r"version|status|robots\.txt|favicon\.ico|static|assets|public|docs|openapi(\.json)?|callback|oauth2?|sso|saml|acs|"
    r"token|refresh|forgot|reset|password-?reset|verify-?email|activate|webhooks?|csrf|well-known|metrics)([/_.-]|$)", re.IGNORECASE)


def _words(name: str) -> set[str]:
    return {w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)}


def looks_like_check(name: str) -> bool:
    words = _words(name)
    if words & _NOT_CHECKS:
        return False
    return bool(words & _CHECK_WORDS or words & _VERBS and words & _OBJECTS or {"api", "key"} <= words
                or {"user", "passes", "test"} <= words)


@dataclass(frozen=True)
class Check:
    name: str
    where: str  # route, router, registration, app or function
    sure: bool = True  # False when the code does not show that it applies, or that it turns anyone away


@dataclass
class Route:
    framework: str
    router: Key
    method: str
    path: str
    file: str
    line: int
    handler: str = ""
    checks: list[Check] = field(default_factory=list)
    public: bool = False  # the code says that everyone may use it


@dataclass
class Mount:
    """One router registered on another."""
    parent: Key
    child: Key
    prefix: str
    checks: list[Check]
    file: str
    line: int


@dataclass
class Found:
    routes: list[Route] = field(default_factory=list)
    mounts: list[Mount] = field(default_factory=list)
    roots: set[Key] = field(default_factory=set)  # applications, which need no registration
    checks: dict[Key, list[Check]] = field(default_factory=lambda: defaultdict(list))  # on a whole router
    prefixes: dict[Key, str] = field(default_factory=dict)


def _join(*parts: str) -> str:
    path = "/".join(p.strip("/") for p in parts if p.strip("/"))
    return f"/{path}" + ("/" if parts[-1].endswith("/") and path else "")


# --- Python -----------------------------------------------------------------------

_APPS = {"FastAPI": "FastAPI", "Flask": "Flask", "Quart": "Flask"}
_ROUTERS = {"APIRouter": "FastAPI", "Blueprint": "Flask", "DefaultRouter": "Django", "SimpleRouter": "Django"}
_REST_VIEWS = re.compile(r"(APIView|ViewSet|ViewSetMixin)$")

_Function = ast.FunctionDef | ast.AsyncFunctionDef


def _last(node: ast.expr) -> str:
    """The last name of a.b.c or a.b.c(...)."""
    if isinstance(node, ast.Call):
        node = node.func
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _text(node: ast.expr | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _path(node: ast.expr | None) -> str:
    return _text(node) or ("" if node is None or isinstance(node, ast.Constant) else "{" + ast.unparse(node)[:60] + "}")


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _items(node: ast.expr | None) -> list[ast.expr]:
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        return list(node.elts)
    if isinstance(node, ast.BinOp):
        return _items(node.left) + _items(node.right)
    return []


class _Module:
    def __init__(self, file: str, tree: ast.Module, resolver: codemap._Resolver):
        self.file = file
        self.nodes = list(ast.walk(tree))
        self.functions: dict[str, _Function] = {}
        self.classes: dict[str, ast.ClassDef] = {}
        self.values: dict[str, ast.expr] = {}
        self.names: dict[str, Key] = {}  # imported names; an empty second part means the whole file
        for node in self.nodes:
            if isinstance(node, _Function):
                self.functions.setdefault(node.name, node)
            elif isinstance(node, ast.ClassDef):
                self.classes.setdefault(node.name, node)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    self.values.setdefault(ast.unparse(target), node.value)
            elif isinstance(node, ast.AnnAssign) and node.value:
                self.values.setdefault(ast.unparse(node.target), node.value)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    for found in resolver.python(file, 0, a.name, []):
                        self.names[a.asname or a.name] = (found, "")
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    for found in resolver.python(file, node.level, node.module or "", [a.name]):
                        path = Path(found)
                        stem = path.parent.name if path.name == "__init__.py" else path.stem
                        whole = stem == a.name and (node.module or "").rpartition(".")[2] != a.name
                        self.names[a.asname or a.name] = (found, "" if whole else a.name)


class _Python:
    def __init__(self, trees: dict[str, ast.Module], resolver: codemap._Resolver, found: Found):
        self.found, self.resolver = found, resolver
        self.modules = {file: _Module(file, tree, resolver) for file, tree in trees.items()}
        self.routers: dict[Key, str] = {}  # to their framework
        self.rest_default: list[Check] = []
        self.django_checks: list[Check] = []

    # Names

    def refer(self, file: str, node: ast.expr | str) -> Key | None:
        """The file and name that an expression such as `users.router` leads to."""
        name = node if isinstance(node, str) else ast.unparse(node)
        for _ in range(_MAX_DEPTH):
            module = self.modules.get(file)
            if not module:
                return None
            if name in module.functions or name in module.classes or name in module.values:
                return file, name
            parts = name.split(".")
            for n in range(len(parts), 0, -1):
                if target := module.names.get(".".join(parts[:n])):
                    break
            else:
                return None
            file, name = target[0], ".".join(x for x in (target[1], *parts[n:]) if x)
            if not name:
                return file, ""
        return None

    def value(self, file: str, node: ast.expr | None) -> tuple[str, ast.expr | None]:
        """Follow a name to what was assigned to it."""
        for _ in range(_MAX_DEPTH):
            if not isinstance(node, ast.Name | ast.Attribute):
                break
            key = self.refer(file, node)
            if not key or key[1] not in self.modules[key[0]].values:
                break
            file, node = key[0], self.modules[key[0]].values[key[1]]
        return file, node

    def definition(self, file: str, node: ast.expr) -> tuple[str, _Function | ast.ClassDef] | None:
        key = self.refer(file, node)
        if not key:
            return None
        module = self.modules[key[0]]
        found = module.functions.get(key[1]) or module.classes.get(key[1])
        return (key[0], found) if found else None

    # Checks

    def refuses(self, file: str, node: ast.AST, depth: int = 0) -> str:
        """ "yes" when this code answers 401 or 403, "maybe" when it can stop in another way, else ""."""
        maybe = ""
        for n in ast.walk(node):
            if isinstance(n, ast.Constant) and n.value in (401, 403) or \
                    isinstance(n, ast.Attribute) and re.search(r"(^|_)40[13]($|_)", n.attr):
                return "yes"
            if isinstance(n, ast.Raise):
                maybe = "maybe"
                if n.exc and _words(_last(n.exc)) & _REFUSALS:
                    return "yes"
            if isinstance(n, ast.Call):
                name = _last(n.func)
                if name in ("abort", "redirect", "redirect_to_login"):
                    maybe = "maybe"
                elif name in ("Depends", "Security") and n.args and depth < 3:
                    inner = self.dependency(file, n, "", depth + 1)
                    if inner and inner.sure:
                        return "yes"
                elif looks_like_check(name) and n is not node:
                    maybe = "maybe"
        return maybe

    def dependency(self, file: str, call: ast.Call, where: str, depth: int = 0) -> Check | None:
        """The check in Depends(...) or Security(...), if it is one."""
        if not call.args:
            return None  # the class of the parameter, which holds values
        target: ast.expr | None = call.args[0]
        name = _last(call.args[0])
        file, target = self.value(file, target) if isinstance(target, ast.Name | ast.Attribute) else (file, target)
        assert target
        # Depends(require_role("admin")) calls a function that makes the check.
        maker = target.func if isinstance(target, ast.Call) else target
        defined = self.definition(file, maker)
        named = looks_like_check(name) or looks_like_check(_last(maker))
        if not defined:
            return Check(name or ast.unparse(target)[:60], where, sure=named) if named or not _words(name) & _NOT_CHECKS else None
        refusal = self.refuses(*defined, depth) if depth < 3 else ""
        if refusal == "yes" or named:
            return Check(name, where, sure=bool(refusal))
        return None

    def dependencies(self, file: str, node: ast.expr | None, where: str) -> list[Check]:
        """From dependencies=[...], or from a default or annotation."""
        file, node = self.value(file, node)
        if isinstance(node, ast.BinOp):
            return self.dependencies(file, node.left, where) + self.dependencies(file, node.right, where)
        if isinstance(node, ast.Call) and _last(node) in ("Depends", "Security"):
            check = self.dependency(file, node, where)
            return [check] if check else []
        if isinstance(node, ast.Subscript) and _last(node.value) == "Annotated":
            node = node.slice
        return [c for item in _items(node) if not isinstance(item, ast.Constant) for c in self.dependencies(file, item, where)]

    def decorator(self, file: str, node: ast.expr, where: str = "route") -> Check | None:
        name = _last(node)
        inner = [a for a in node.args if isinstance(a, ast.Name | ast.Attribute | ast.Call)] if isinstance(node, ast.Call) else []
        if name == "method_decorator" and inner:
            return self.decorator(file, inner[0], where)
        if _words(name) & _NOT_CHECKS:
            return None
        defined = self.definition(file, node.func if isinstance(node, ast.Call) else node)
        refusal = self.refuses(*defined) if defined else ""
        if looks_like_check(name):
            return Check(name, where, sure=not defined or bool(refusal))
        return Check(name, where) if refusal == "yes" else None

    def in_function(self, file: str, node: ast.AST) -> list[Check]:
        """What the function itself does cannot be judged from the outside."""
        names = [_last(n.func) for part in getattr(node, "body", []) for n in ast.walk(part)
                 if isinstance(n, ast.Call) and looks_like_check(_last(n.func))]
        body = ast.Module(body=list(getattr(node, "body", [])), type_ignores=[])
        if names or self.refuses(file, body) == "yes":
            return [Check(names[0] if names else "answers 401 or 403", "function", sure=False)]
        return []

    def on_function(self, file: str, function: _Function, decorators: list[ast.expr]) -> list[Check]:
        checks = [c for d in decorators if (c := self.decorator(file, d))]
        a = function.args
        for node in [*a.defaults, *a.kw_defaults, *(x.annotation for x in [*a.posonlyargs, *a.args, *a.kwonlyargs])]:
            checks += self.dependencies(file, node, "route")
        return checks + self.in_function(file, function)

    # FastAPI and Flask

    def router(self, file: str, node: ast.expr) -> tuple[Key, str] | None:
        key = self.refer(file, node)
        return (key, self.routers[key]) if key in self.routers else None

    def collect(self) -> None:
        for file, module in self.modules.items():
            for name, value in module.values.items():
                kind = _last(value) if isinstance(value, ast.Call) else ""
                if kind not in _APPS and kind not in _ROUTERS:
                    continue
                assert isinstance(value, ast.Call)
                key = (file, name)
                self.routers[key] = _APPS.get(kind) or _ROUTERS[kind]
                if kind in _APPS:
                    self.found.roots.add(key)
                self.found.prefixes[key] = _path(_keyword(value, "prefix") or _keyword(value, "url_prefix"))
        for (file, name), _ in list(self.routers.items()):
            value = self.modules[file].values[name]
            assert isinstance(value, ast.Call)
            where = "app" if (file, name) in self.found.roots else "router"
            self.found.checks[(file, name)] += self.dependencies(file, _keyword(value, "dependencies"), where)
        self._django_settings()
        for file, module in self.modules.items():
            for node in module.nodes:
                if isinstance(node, _Function):
                    self._decorated(file, node)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    self._registered(file, node, node.func)
        self._django()

    def _decorated(self, file: str, function: _Function) -> None:
        for n, decorator in enumerate(function.decorator_list):
            node = decorator.func if isinstance(decorator, ast.Call) else decorator
            if not isinstance(node, ast.Attribute):
                continue
            known = self.router(file, node.value)
            if known and node.attr in ("before_request", "before_app_request", "middleware"):
                self._before(known[0], file, function, known[0] in self.found.roots or node.attr != "before_request")
                continue
            if not isinstance(decorator, ast.Call) or node.attr not in (*_METHODS, "route", "api_route", "websocket"):
                continue
            path = decorator.args[0] if decorator.args else _keyword(decorator, "path") or _keyword(decorator, "rule")
            if not known and not _text(path).startswith("/"):
                continue
            key, framework = known or ((file, ast.unparse(node.value)), "Flask" if node.attr == "route" else "FastAPI")
            # A decorator above this one wraps the function after it was registered, so it does nothing for the route.
            checks = self.on_function(file, function, function.decorator_list[n + 1:])
            checks += self.dependencies(file, _keyword(decorator, "dependencies"), "route")
            for method in self._methods(decorator, node.attr):
                self.found.routes.append(Route(framework, key, method, _path(path), file, decorator.lineno, function.name, checks))

    @staticmethod
    def _methods(call: ast.Call, name: str) -> list[str]:
        if name == "websocket":
            return ["WEBSOCKET"]
        if name in _METHODS:
            return [name.upper()]
        return [m.upper() for item in _items(_keyword(call, "methods")) if (m := _text(item))] or ["GET"]

    def _before(self, key: Key, file: str, function: ast.AST, whole_app: bool) -> None:
        """Code that runs before each request. For a whole application it usually lets some paths through."""
        name = getattr(function, "name", "")
        refusal = self.refuses(file, function)
        if refusal == "yes" or looks_like_check(name) or refusal and any(
                self.decorator(file, d) for d in getattr(function, "decorator_list", [])):
            self.found.checks[key].append(Check(name, "app" if whole_app else "router", sure=not whole_app and bool(refusal)))

    def _registered(self, file: str, call: ast.Call, func: ast.Attribute) -> None:
        name = func.attr
        if name not in ("include_router", "register_blueprint", "add_middleware", "before_request", "add_api_route",
                        "add_url_rule", "register"):
            return
        parent = self.router(file, func.value)
        first = call.args[0] if call.args else None
        if name in ("include_router", "register_blueprint"):
            first = first or _keyword(call, "router") or _keyword(call, "blueprint")
            child = self.router(file, first) if first else None
            if child:
                key = parent[0] if parent else (file, ast.unparse(func.value))
                prefix = _keyword(call, "prefix") or _keyword(call, "url_prefix")
                self.found.mounts.append(Mount(
                    key, child[0], _path(prefix), self.dependencies(file, _keyword(call, "dependencies"), "registration"),
                    file, call.lineno))
                if name == "register_blueprint" and prefix:
                    self.found.prefixes[child[0]] = ""  # it replaces the prefix of the blueprint
        elif not parent or first is None:
            return
        elif name in ("add_middleware", "before_request"):
            defined = self.definition(file, first)
            if defined:
                self._before(parent[0], *defined, whole_app=parent[0] in self.found.roots)
            elif looks_like_check(_last(first)):
                self.found.checks[parent[0]].append(Check(_last(first), "app", sure=False))
        elif name in ("add_api_route", "add_url_rule"):
            view = _keyword(call, "endpoint" if name == "add_api_route" else "view_func")
            view = view or (call.args[-1] if len(call.args) > 1 else None)
            handler, checks, _, _ = self.view(file, view) if view else ("", [], False, False)
            checks = checks + self.dependencies(file, _keyword(call, "dependencies"), "route")
            for method in self._methods(call, "route"):
                self.found.routes.append(Route(parent[1], parent[0], method, _path(first), file, call.lineno, handler, checks))
        elif name == "register" and parent[1] == "Django" and len(call.args) > 1:
            handler, checks, _, public = self.view(file, call.args[1])
            self.found.routes.append(Route("Django", parent[0], "*", _path(first), file, call.lineno, handler,
                                           checks + ([] if public else self._rest(checks)), public))

    # Views, for Django and for routes that are added with a call

    def view(self, file: str, node: ast.expr) -> tuple[str, list[Check], bool, bool]:
        """Name, checks, whether it is a Django REST framework view, and whether it is public on purpose."""
        checks = []
        while isinstance(node, ast.Call) and _last(node) != "as_view" and node.args:
            # login_required(view), or user_passes_test(...)(view)
            wrapper = node.func.func if isinstance(node.func, ast.Call) else node.func
            if check := self.decorator(file, wrapper):
                checks.append(check)
            node = node.args[0]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            node = node.func.value
        defined = self.definition(file, node)
        name = _last(node)
        if not defined:
            return name, [*checks, Check(f"{name or 'view'} was not found", "function", sure=False)], False, False
        file, target = defined
        if isinstance(target, ast.ClassDef):
            return self._class(file, target, checks)
        decorators = {_last(d): d for d in target.decorator_list}
        chosen = decorators.get("permission_classes")
        allowed = _items(chosen.args[0]) if isinstance(chosen, ast.Call) and chosen.args else []
        checks += self._permissions(allowed)
        others = [d for d in target.decorator_list if _last(d) != "permission_classes"]
        public = "login_not_required" in decorators or bool(allowed) and not self._permissions(allowed)
        return target.name, checks + self.on_function(file, target, others), "api_view" in decorators and not chosen, public

    @staticmethod
    def _permissions(items: Iterable[ast.expr]) -> list[Check]:
        return [Check(_last(i), "route") for i in items if _last(i) and _last(i) != "AllowAny"]

    def _class(self, file: str, target: ast.ClassDef, checks: list[Check], depth: int = 0) -> tuple[str, list[Check], bool, bool]:
        checks, rest, public = list(checks), False, False
        checks += [c for d in target.decorator_list if (c := self.decorator(file, d))]
        permissions = None
        for item in target.body:
            if isinstance(item, ast.Assign) and _last(item.targets[0]) in ("permission_classes", "decorators"):
                listed = _items(self.value(file, item.value)[1])
                if _last(item.targets[0]) == "decorators":
                    checks += [c for d in listed if (c := self.decorator(file, d))]
                else:
                    permissions = self._permissions(listed)
                    checks += permissions
                    public = bool(listed) and not permissions
            elif isinstance(item, _Function):
                checks += self.in_function(file, item)
                if item.name == "get_permissions":
                    checks.append(Check("get_permissions", "function", sure=False))
        for base in target.bases:
            name = _last(base)
            rest = rest or bool(_REST_VIEWS.search(name))
            defined = self.definition(file, base)
            if defined and isinstance(defined[1], ast.ClassDef) and depth < _MAX_DEPTH and defined[1] is not target:
                _, more, is_rest, is_public = self._class(defined[0], defined[1], [], depth + 1)
                rest = rest or is_rest
                if permissions is None:
                    checks, public = checks + more, public or is_public
            elif looks_like_check(name):
                checks.append(Check(name, "route"))
        return target.name, checks, rest and permissions is None, public

    def _rest(self, checks: list[Check]) -> list[Check]:
        return [] if any(c.sure for c in checks) else self.rest_default

    # Django

    def _django_settings(self) -> None:
        for module in self.modules.values():
            for name in ("REST_FRAMEWORK", "MIDDLEWARE"):
                value = module.values.get(name)
                if name == "REST_FRAMEWORK" and isinstance(value, ast.Dict):
                    for k, v in zip(value.keys, value.values, strict=True):
                        if k is not None and _text(k) == "DEFAULT_PERMISSION_CLASSES":
                            self.rest_default = [Check(n, "app") for i in _items(v)
                                                 if (n := _text(i).rpartition(".")[2]) and n != "AllowAny"]
                elif name == "MIDDLEWARE":
                    for item in map(_text, _items(value)):
                        n = item.rpartition(".")[2]
                        if n == "LoginRequiredMiddleware":
                            self.django_checks.append(Check(n, "app", sure=item.startswith("django.")))
                        elif not item.startswith("django.") and looks_like_check(n):
                            self.django_checks.append(Check(n, "app", sure=False))

    def _django(self) -> None:
        for file, module in self.modules.items():
            lists = [node.value for node in module.nodes
                     if isinstance(node, ast.Assign) and any(ast.unparse(t) == "urlpatterns" for t in node.targets)
                     or isinstance(node, ast.AugAssign) and ast.unparse(node.target) == "urlpatterns"]
            if lists:
                key = (file, "urlpatterns")
                self.found.roots.add(key)  # Django cannot guard an include, so where it is included settles nothing more
                for value in lists:
                    self._patterns(key, file, value)

    def _patterns(self, key: Key, file: str, value: ast.expr) -> None:
        if isinstance(value, ast.BinOp):
            self._patterns(key, file, value.left)
            self._patterns(key, file, value.right)
        elif isinstance(value, ast.Attribute) and value.attr == "urls" and (child := self.router(file, value.value)):
            self.found.mounts.append(Mount(key, child[0], "", [], file, value.lineno))
        for item in _items(value) if not isinstance(value, ast.BinOp) else []:
            if not isinstance(item, ast.Call) or _last(item) not in ("path", "re_path", "url") or len(item.args) < 2:
                continue
            path, view = _path(item.args[0]).lstrip("^").rstrip("$"), item.args[1]
            if isinstance(view, ast.Call) and _last(view) == "include" and view.args:
                child_key = self._included(file, view.args[0])
                if child_key:
                    self.found.mounts.append(Mount(key, child_key, path, [], file, item.lineno))
                continue
            if ast.unparse(view).endswith("site.urls"):
                continue  # the admin pages, which have their own sign-in
            handler, checks, rest, public = self.view(file, view)
            checks = checks + (self._rest(checks) if rest else []) + ([] if public else self.django_checks)
            self.found.routes.append(Route("Django", key, "*", path, file, item.lineno, handler, checks, public))

    def _included(self, file: str, node: ast.expr) -> Key | None:
        if isinstance(node, ast.Tuple) and node.elts:
            node = node.elts[0]
        if dotted := _text(node):
            ending = dotted.replace(".", "/") + ".py"
            return next(((f, "urlpatterns") for f in sorted(self.modules, key=len) if f == ending or f.endswith(f"/{ending}")), None)
        if isinstance(node, ast.Attribute) and node.attr == "urls" and (child := self.router(file, node.value)):
            return child[0]
        target = self.refer(file, node)
        return (target[0], "urlpatterns") if target and not target[1] else None


# --- Express ------------------------------------------------------------------------

_NAME = r"[A-Za-z_$][\w$]*"
_JS_ROUTER = re.compile(rf"\b({_NAME})\s*(?::\s*[\w.]+\s*)?=\s*(?:(express)\s*\(\s*\)|(?:express\s*\.\s*)?Router\s*\()")
_JS_REQUIRE = re.compile(rf"\b(?:const|let|var)\s+({_NAME}|\{{[^}}]*\}})\s*=\s*require\(\s*(['\"])([^'\"\n]+)\2\s*\)(?:\.({_NAME}))?")
_JS_IMPORT = re.compile(rf"\bimport\s+(?:type\s+)?((?:{_NAME}|\*\s+as\s+{_NAME}|\{{[^}}]*\}}|\s|,)+?)\s+from\s*(['\"])([^'\"\n]+)\2")
_JS_DEFAULT = re.compile(rf"\b(?:module\.exports\s*=|export\s+default)\s+({_NAME})\s*(?:;|\n|$)")
_JS_CALL = re.compile(rf"(?<![\w$.])({_NAME})\s*\.\s*(get|post|put|patch|delete|options|head|all|use|route)\s*(?:<[^()]*>)?\(")
_JS_CHAIN = re.compile(r"\s*\.\s*(get|post|put|patch|delete|options|head|all)\s*\(")
_REFUSES = re.compile(r"\b40[13]\b|unauthori[sz]ed|forbidden", re.IGNORECASE)
_STOPS = re.compile(r"\b40[13]\b|unauthori[sz]ed|forbidden|\bthrow\b|\bredirect\s*\(|\bnext\s*\(\s*[^)\s]", re.IGNORECASE)


def _mask(text: str) -> str:
    """The code with comments and the insides of strings blanked, so that positions hold."""
    out = list(text)
    i, last = 0, ""
    while i < len(text):
        c, two = text[i], text[i:i + 2]
        end = i + 1
        if two == "//":
            end = text.find("\n", i)
            end = len(text) if end < 0 else end
            start = i
        elif two == "/*":
            end = text.find("*/", i + 2)
            end = len(text) if end < 0 else end + 2
            start = i
        elif c in "'\"`" or c == "/" and (not last or last in "(,=:[!&|?{};"):
            in_class = False
            while end < len(text) and (text[end] != c or in_class) and (c == "`" or text[end] != "\n"):
                if c == "/":
                    in_class = text[end] == "[" or in_class and text[end] != "]"
                end += 2 if text[end] == "\\" else 1
            start, end, last = i + 1, min(end, len(text)), c
            for n in range(start, end):
                out[n] = "\n" if text[n] == "\n" else " "
            i = end + 1
            continue
        else:
            last = last if c.isspace() else c
            i = end
            continue
        for n in range(start, end):
            out[n] = "\n" if text[n] == "\n" else " "
        i = end
    return "".join(out)


class _Script:
    def __init__(self, file: str, text: str, resolver: codemap._Resolver):
        self.file, self.text, self.code = file, text, _mask(text)
        self.routers = {m[1]: bool(m[2]) for m in _JS_ROUTER.finditer(self.code)}
        self.names: dict[str, Key] = {}
        for m in [*_JS_REQUIRE.finditer(text), *_JS_IMPORT.finditer(text)]:
            target = resolver.javascript(file, m[3])
            if not target or not self.code[m.start()].strip():
                continue  # a package, or a comment
            own = m[4] if m.re is _JS_REQUIRE else None
            for part in re.findall(rf"\{{[^}}]*\}}|\*\s+as\s+{_NAME}|{_NAME}", m[1]):
                if part.startswith("{"):
                    for item in filter(None, (x.strip() for x in part[1:-1].split(","))):
                        pair = re.split(r"\s+as\s+|\s*:\s*", item)
                        self.names[pair[-1]] = (target, pair[0].removeprefix("type "))
                else:
                    self.names[part.split()[-1]] = (target, own or "")
        self.default = {m[1] for m in _JS_DEFAULT.finditer(self.code)}

    def line(self, position: int) -> int:
        return self.text.count("\n", 0, position) + 1

    def close(self, start: int) -> int:
        """The position of the bracket that closes the one at `start`."""
        depth = 0
        for i in range(start, len(self.code)):
            c = self.code[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if not depth:
                    return i
        return len(self.code) - 1

    def split(self, start: int, end: int) -> list[tuple[int, int]]:
        """The parts between two positions that are separated by commas."""
        parts, depth, begin = [], 0, start
        for i in range(start, end):
            c = self.code[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "," and not depth:
                parts.append((begin, i))
                begin = i + 1
        parts.append((begin, end))
        return [(a, b) for a, b in parts if self.text[a:b].strip()]

    def function(self, name: str) -> str | None:
        """The code of a function that is defined here."""
        m = re.search(rf"\bfunction\s+{re.escape(name)}\s*\(|(?<![\w$.]){re.escape(name)}\s*(?::[^=\n]+)?=\s*(?:async\s*)?"
                      rf"(?:function\b|\(|{_NAME}\s*=>)|exports\.{re.escape(name)}\s*=", self.code)
        if not m:
            return None
        body = self.code.find("{", m.end() - 1)
        return self.text[m.start():self.close(body) + 1] if body >= 0 else self.text[m.start():m.end() + 300]


class _Express:
    def __init__(self, texts: dict[str, str], resolver: codemap._Resolver, found: Found):
        self.found = found
        self.scripts = {file: _Script(file, text, resolver) for file, text in texts.items()}

    def router(self, file: str, expression: str) -> Key | None:
        script = self.scripts[file]
        if m := re.fullmatch(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)", expression):
            target: Key | None = next(((f, "") for f in [codemap._Resolver(set(self.scripts)).javascript(file, m[1])] if f), None)
        elif expression in script.routers:
            return file, expression
        else:
            head, _, member = expression.partition(".")
            target = script.names.get(head)
            if target and member:
                target = (target[0], member)
        if not target or target[0] not in self.scripts:
            return None
        there = self.scripts[target[0]]
        if target[1] in there.routers:
            return target
        names = there.default & there.routers.keys() or there.routers.keys()
        return (target[0], next(iter(names))) if len(names) == 1 else None

    def check(self, file: str, expression: str, where: str) -> Check | None:
        script = self.scripts[file]
        if re.match(rf"(async\s*)?(function\b|\([^)]*\)\s*(:[^=]+)?=>|{_NAME}\s*=>)", expression):
            return Check("inline function", where, sure=False) if _REFUSES.search(expression) else None
        m = re.match(rf"{_NAME}(?:\s*\.\s*{_NAME})*", expression)
        if not m:
            return None
        name = re.sub(r"\s", "", m[0])
        head, _, member = name.partition(".")
        target = script.names.get(head)
        there = self.scripts.get(target[0]) if target else script
        short = member.rpartition(".")[2] or (target[1] if target else "") or head
        code = there.function(short) if there else None
        if code is None and there and target and not member and len(there.default) == 1:
            code = there.function(next(iter(there.default)))
        if looks_like_check(short) or looks_like_check(name):
            return Check(name, where, sure=code is None or bool(_STOPS.search(code)))
        return Check(name, where) if code and _REFUSES.search(code) and not _words(name) & _NOT_CHECKS else None

    def _flat(self, script: _Script, parts: list[tuple[int, int]]) -> Iterator[str]:
        for a, b in parts:
            text = script.text[a:b].strip()
            if text.startswith("["):
                start = script.code.index("[", a)
                yield from self._flat(script, script.split(start + 1, script.close(start)))
            else:
                yield text

    def _checks(self, script: _Script, parts: list[tuple[int, int]], where: str) -> list[Check]:
        return [c for text in self._flat(script, parts) if (c := self.check(script.file, text, where))]

    def _handler(self, script: _Script, part: tuple[int, int]) -> tuple[str, list[Check]]:
        text = script.text[part[0]:part[1]].strip()
        m = re.fullmatch(rf"{_NAME}(\.{_NAME})*", text)
        code: str | None = text
        if m:
            head, _, member = text.partition(".")
            target = script.names.get(head)
            there = self.scripts.get(target[0]) if target else script
            code = there.function(member or (target[1] if target else "") or head) if there else None
        inside = [Check("answers 401 or 403", "function", sure=False)] if code and _REFUSES.search(code) else []
        return (text if m else ""), inside

    def collect(self) -> None:
        for file, script in self.scripts.items():
            for name, is_app in script.routers.items():
                if is_app:
                    self.found.roots.add((file, name))
            before: dict[str, list[tuple[str, Check]]] = defaultdict(list)  # router to (path, check) so far
            for m in _JS_CALL.finditer(script.code):
                name, verb = m[1], m[2]
                known = name in script.routers
                if not known and name not in ("app", "router"):
                    continue
                start = m.end() - 1
                parts = script.split(start + 1, script.close(start))
                if not parts:
                    continue
                first = script.text[parts[0][0]:parts[0][1]].strip()
                quoted = first[:1] in "'\"`"
                path = first[1:-1] if quoted else first[:60]
                if verb == "use":
                    self._use(file, name, m.start(), parts[1:] if quoted else parts, path if quoted else "", before[name])
                    continue
                if verb == "route":
                    position = script.close(start) + 1
                    while chained := _JS_CHAIN.match(script.code, position):
                        inner = chained.end() - 1
                        self._route(script, name, chained[1], path, chained.start(1),
                                    script.split(inner + 1, script.close(inner)), before[name])
                        position = script.close(inner) + 1
                elif len(parts) > 1:
                    self._route(script, name, verb, path, m.start(), parts[1:], before[name])

    @staticmethod
    def _applies(before: list[tuple[str, Check]], path: str) -> list[Check]:
        return [c for prefix, c in before if path == prefix or path.startswith(prefix.rstrip("/") + "/") or prefix in ("", "/")]

    def _route(self, script: _Script, name: str, verb: str, path: str, position: int, parts: list[tuple[int, int]],
               before: list[tuple[str, Check]]) -> None:
        if not parts:
            return
        handler, inside = self._handler(script, parts[-1])
        self.found.routes.append(Route(
            "Express", (script.file, name), "*" if verb == "all" else verb.upper(), path, script.file, script.line(position), handler,
            [*self._applies(before, path), *self._checks(script, parts[:-1], "route"), *inside]))

    def _use(self, file: str, name: str, position: int, parts: list[tuple[int, int]], path: str,
             before: list[tuple[str, Check]]) -> None:
        script = self.scripts[file]
        where = "app" if script.routers.get(name) else "router"
        checks: list[Check] = []
        mounted = False
        for text in self._flat(script, parts):
            if child := self.router(file, text):
                mounted = True
                self.found.mounts.append(Mount((file, name), child, path, [*self._applies(before, path), *checks], file,
                                               script.line(position)))
            elif check := self.check(file, text, "registration"):
                checks.append(check)
        if not mounted:  # it runs for everything that is registered after it
            before += [(path, Check(c.name, where, c.sure)) for c in checks]


# --- the table -----------------------------------------------------------------------


def _places(found: Found, by_child: dict[Key, list[Mount]], router: Key, depth: int = 0) -> list[tuple[str, list[Check], bool]]:
    """(prefix, checks, registered) for each place where a router ends up."""
    own = (found.prefixes.get(router, ""), found.checks.get(router, []))
    mounts = by_child.get(router, [])
    if not mounts or depth >= _MAX_DEPTH:
        return [(own[0], own[1], router in found.roots)]
    return [
        (_join(prefix, mount.prefix, own[0]), [*checks, *mount.checks, *own[1]], registered)
        for mount in mounts for prefix, checks, registered in _places(found, by_child, mount.parent, depth + 1)
    ][:_MAX_PLACES]


def _status(checks: list[Check], registered: bool) -> str:
    if any(c.sure for c in checks):
        return "guarded"
    return "unknown" if checks or not registered else "open"


def _table(found: Found) -> tuple[list[dict], dict[Key, list[dict]]]:
    by_child: dict[Key, list[Mount]] = defaultdict(list)
    for mount in found.mounts:
        by_child[mount.child].append(mount)
    rows, by_router = [], defaultdict(list)
    seen = set()
    for route in found.routes:
        for prefix, checks, registered in _places(found, by_child, route.router):
            every = list(dict.fromkeys([*checks, *route.checks]))
            path = _join(prefix, route.path)
            row = {
                "framework": route.framework, "method": route.method, "path": path, "file": route.file, "line": route.line,
                "handler": route.handler, "status": _status(every, registered), "registered": registered,
                "public": route.public or path == "/" or bool(_PUBLIC.search(path)),
                "checks": [{"name": c.name, "where": c.where, "sure": c.sure} for c in every],
            }
            by_router[route.router].append(row)
            if (key := (route.method, path, route.file, route.line)) not in seen:
                seen.add(key)
                rows.append(row)
    return sorted(rows, key=lambda r: (r["path"], r["method"], r["file"], r["line"])), by_router


def _check_name(rows: Iterable[dict]) -> str:
    return next(c["name"] for r in rows if r["status"] == "guarded" for c in r["checks"] if c["sure"])


def _findings(found: Found, rows: list[dict], by_router: dict[Key, list[dict]]) -> list[dict]:
    """Routes, and whole routers, without the check that most of their neighbors have."""
    findings = []
    by_file = defaultdict(list)
    for row in rows:
        by_file[row["file"]].append(row)
    for file, group in by_file.items():
        guarded = [r for r in group if r["status"] == "guarded"]
        bare = [r for r in group if r["status"] == "open" and not r["public"]]
        if guarded and len(guarded) >= len(bare):
            findings += [{"rule": "unguarded-route", "file": file, "line": r["line"], "method": r["method"], "path": r["path"],
                          "example": _check_name(guarded)} for r in bare]
    siblings: dict[Key, list[Mount]] = defaultdict(list)
    for mount in found.mounts:
        siblings[mount.parent].append(mount)
    for mounts in siblings.values():
        whole = [(m, [r for r in by_router.get(m.child, []) if not r["public"]]) for m in mounts]
        guarded_mounts = [rows for _, rows in whole if rows and all(r["status"] == "guarded" for r in rows)]
        open_mounts = [(m, rows) for m, rows in whole if rows and all(r["status"] == "open" for r in rows)]
        if len(guarded_mounts) >= max(2, len(open_mounts)):
            findings += [{"rule": "unguarded-router", "file": m.file, "line": m.line, "method": "", "path": rows[0]["path"],
                          "count": len(rows), "writes": any(r["method"] not in ("GET", "HEAD", "OPTIONS", "*") for r in rows),
                          "example": _check_name(guarded_mounts[0])} for m, rows in open_mounts]
    return findings


def build(code: Path) -> dict:
    trees: dict[str, ast.Module] = {}
    scripts: dict[str, str] = {}
    files: set[str] = set()
    unread: list[str] = []
    express = False
    for root, _, names in os.walk(code):
        for name in names:
            path = Path(root) / name
            file = path.relative_to(code).as_posix()
            if not name.endswith((".py", ".ts", ".js", ".mjs", ".cjs")) or codemap.TEST_CODE.search(file) or ".min." in name:
                continue
            files.add(file)
            text = path.read_text(encoding="utf-8-sig", errors="replace")
            if name.endswith(".py"):
                try:
                    trees[file] = ast.parse(text)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    unread.append(file)
            elif len(text) < 400 * (text.count("\n") + 1):  # longer lines are generated code
                scripts[file] = text
                express = express or bool(re.search(r"""['"]express['"]""", text))
    resolver = codemap._Resolver(files)
    found = Found()
    _Python(trees, resolver, found).collect()
    if express:
        _Express(scripts, resolver, found).collect()
    rows, by_router = _table(found)
    return {"routes": rows, "findings": _findings(found, rows, by_router), "unread": sorted(unread)}


if __name__ == "__main__":
    if sys.argv[1:] == ["--version"]:
        print("1.0")
    else:
        Path(sys.argv[2]).write_text(json.dumps(build(Path(sys.argv[1]))), encoding="utf-8")
