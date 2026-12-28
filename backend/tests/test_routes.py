"""The route table: which access checks apply to each route, wherever they are written."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from app.services import codemap, routes

FASTAPI_DEPS = """
from fastapi import Depends, HTTPException
def get_db(): yield 1
def require_user(token: str = ""):
    if not token:
        raise HTTPException(status_code=401)
def tenant(x_tenant: str = ""):
    if not x_tenant:
        raise HTTPException(403)
def current_user_optional(): return None
"""


def _write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _table(root, files):
    _write(root, files)
    result = routes.build(root)
    return {f"{r['method']} {r['path']}": r for r in result["routes"]}, result["findings"]


def _checks(row):
    return [(c["name"], c["where"]) for c in row["checks"]]


def test_a_check_where_the_router_is_registered_is_shown(tmp_path):
    table, findings = _table(tmp_path, {
        "app/__init__.py": "", "app/deps.py": FASTAPI_DEPS,
        "app/users.py": "from fastapi import APIRouter\nrouter = APIRouter(prefix='/users')\n"
                        "@router.get('/{id}')\ndef read(id): ...\n@router.delete('/{id}')\ndef remove(id): ...\n",
        "app/main.py": "from fastapi import Depends, FastAPI\nfrom app import users\nfrom app.deps import require_user\n"
                       "GUARDS = [Depends(require_user)]\n"
                       "def create():\n    app = FastAPI()\n    app.include_router(users.router, prefix='/api', dependencies=GUARDS)\n",
    })
    assert list(table) == ["DELETE /api/users/{id}", "GET /api/users/{id}"]
    assert all(r["status"] == "guarded" and _checks(r) == [("require_user", "registration")] for r in table.values())
    assert not findings


def test_fastapi_checks_on_the_route_and_its_parameters(tmp_path):
    table, findings = _table(tmp_path, {"deps.py": FASTAPI_DEPS, "main.py": """
from typing import Annotated
from fastapi import Depends, FastAPI
from elsewhere import something
from deps import current_user_optional, get_db, require_user, tenant
app = FastAPI()
User = Annotated[dict, Depends(require_user)]
@app.get('/a')
def a(user: User): ...
@app.get('/b', dependencies=[Depends(tenant)])
def b(db=Depends(get_db)): ...
@app.post('/c')
def c(db=Depends(get_db), user=Depends(current_user_optional)): ...
@app.get('/d')
def d(x=Depends(something)): ...
@app.get('/e')
def e(token):
    if token != 'x':
        raise HTTPException(status_code=401)
@app.post('/login')
def login(): ...
"""})
    assert {k: r["status"] for k, r in table.items()} == {
        "GET /a": "guarded", "GET /b": "guarded", "POST /c": "open", "GET /d": "unknown", "GET /e": "unknown", "POST /login": "open"}
    assert [(f["path"], f["rule"], f["example"]) for f in findings] == [("/c", "unguarded-route", "require_user")]


def test_a_router_without_the_check_that_its_neighbors_have(tmp_path):
    router = "from fastapi import APIRouter\nrouter = APIRouter()\n@router.post('/{}')\ndef f(): ...\n"
    _, findings = _table(tmp_path, {
        "deps.py": FASTAPI_DEPS, **{f"{n}.py": router.replace("{}", n) for n in ("one", "two", "three")},
        "main.py": "from fastapi import Depends, FastAPI\nimport one, two, three\nfrom deps import require_user\napp = FastAPI()\n"
                   "app.include_router(one.router, dependencies=[Depends(require_user)])\n"
                   "app.include_router(two.router, dependencies=[Depends(require_user)])\n"
                   "app.include_router(three.router)\n",
    })
    assert [(f["rule"], f["file"], f["line"], f["path"]) for f in findings] == [("unguarded-router", "main.py", 7, "/three")]


def test_flask_blueprints_and_decorator_order(tmp_path):
    table, findings = _table(tmp_path, {
        "auth.py": "from functools import wraps\nfrom flask import abort\ndef login_required(f):\n    @wraps(f)\n"
                   "    def inner(*a):\n        if not a: abort(401)\n        return f(*a)\n    return inner\n",
        "admin.py": "from flask import Blueprint, abort\nbp = Blueprint('admin', __name__, url_prefix='/admin')\n"
                    "@bp.before_request\ndef only_admins():\n    abort(403)\n"
                    "@bp.route('/x', methods=['GET', 'POST'])\ndef x(): ...\n",
        "loose.py": "from flask import Blueprint\nbp = Blueprint('loose', __name__)\n@bp.route('/loose')\ndef loose(): ...\n",
        "main.py": "from flask import Flask\nfrom admin import bp as admin_bp\nfrom auth import login_required\napp = Flask(__name__)\n"
                   "app.register_blueprint(admin_bp)\n"
                   "@app.route('/good')\n@login_required\ndef good(): ...\n"
                   "@login_required\n@app.route('/bad')\ndef bad(): ...\n",
    })
    assert _checks(table["GET /admin/x"]) == _checks(table["POST /admin/x"]) == [("only_admins", "router")]
    assert table["GET /good"]["status"] == "guarded"
    assert table["GET /bad"]["status"] == "open"  # the decorator above app.route does nothing for the route
    assert table["GET /loose"]["status"] == "unknown"  # it is not registered anywhere
    assert [f["path"] for f in findings] == ["/bad"]


def test_django_urls_views_and_rest_framework(tmp_path):
    table, findings = _table(tmp_path, {
        "site1/settings.py": "MIDDLEWARE = ['django.contrib.auth.middleware.AuthenticationMiddleware']\n"
                             "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n",
        "site1/urls.py": "from django.contrib import admin\nfrom django.urls import include, path\n"
                         "urlpatterns = [path('admin/', admin.site.urls), path('shop/', include('shop.urls'))]\n",
        "shop/__init__.py": "",
        "shop/urls.py": "from django.urls import path\nfrom django.contrib.auth.decorators import login_required\n"
                        "from rest_framework.routers import DefaultRouter\nfrom . import views\n"
                        "router = DefaultRouter()\nrouter.register('items', views.Items)\n"
                        "urlpatterns = [path('a/', views.a), path('b/', login_required(views.b)), path('c/', views.C.as_view()),\n"
                        "  path('d/', views.b), path('e/', views.e), path('f/', views.F.as_view())]\nurlpatterns += router.urls\n",
        "shop/views.py": """
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from rest_framework.decorators import api_view, permission_classes
@login_required
def a(request): ...
def b(request): ...
class C(LoginRequiredMixin, View): ...
@api_view(['GET'])
def e(request): ...
class F(APIView):
    permission_classes = [AllowAny]
class Items(ModelViewSet): ...
""",
    })
    assert {k: (r["status"], _checks(r)) for k, r in table.items()} == {
        "* /shop/a/": ("guarded", [("login_required", "route")]), "* /shop/b/": ("guarded", [("login_required", "route")]),
        "* /shop/c/": ("guarded", [("LoginRequiredMixin", "route")]), "* /shop/d/": ("open", []),
        "* /shop/e/": ("guarded", [("IsAuthenticated", "app")]), "* /shop/f/": ("open", []),
        "* /shop/items": ("guarded", [("IsAuthenticated", "app")])}
    assert [f["path"] for f in findings] == ["/shop/d/"]  # f is open on purpose


def test_express_order_of_registration(tmp_path):
    table, findings = _table(tmp_path, {
        "server.js": """
const express = require('express');
const { requireAuth } = require('./auth');
const app = express();
app.get('/early', (req, res) => res.send('a')); // app.get('/comment', x, y)
app.use('/api', requireAuth, require('./routes/users'));
app.use(requireAuth);
app.get('/late', (req, res) => res.send('/* not a comment'));
app.route('/both').get(list).post(requireRole('admin'), create);
app.get('env');
""",
        "auth.js": "exports.requireAuth = (req, res, next) => { if (!req.user) return res.status(401).end(); next(); };\n",
        "routes/users.js": "import { Router } from 'express';\nimport validate from '../validate';\nconst router: Router = Router();\n"
                           "router.get('/users', validate, async (req, res) => { res.json([]) });\nexport default router;\n",
        "validate.js": "module.exports = function validate(req, res, next) { next(); }\n",
        "client.js": "api.get('/remote', options);\n",
    })
    assert {k: (r["status"], _checks(r)) for k, r in table.items()} == {
        "GET /early": ("open", []), "GET /late": ("guarded", [("requireAuth", "app")]),
        "GET /api/users": ("guarded", [("requireAuth", "registration")]), "GET /both": ("guarded", [("requireAuth", "app")]),
        "POST /both": ("guarded", [("requireAuth", "app"), ("requireRole", "route")])}
    assert [f["path"] for f in findings] == ["/early"]


@pytest.mark.parametrize(("name", "expected"), [
    ("get_current_user", True), ("requireAuth", True), ("isLoggedIn", True), ("ensureUser", True), ("verify_api_key", True),
    ("jwtGuard", True), ("get_db", False), ("get_auth_service", False), ("login_rate_limit", False), ("authRoutes", False),
    ("current_user_optional", False), ("validate", False), ("get_session", False), ("author", False),
])
def test_names_of_checks(name, expected):
    assert routes.looks_like_check(name) is expected


def test_it_runs_alone_and_survives_odd_code(tmp_path):
    code = tmp_path / "code"
    _write(code, {
        "bad.py": "def f(:\n", "loop.py": "from loop import a as a\nx = x\nfrom fastapi import APIRouter\nr = APIRouter()\n"
        "r.include_router(r)\n@r.get(f'/{x}')\ndef f(q=Depends(x), *, w=1): ...\n",
        "odd.js": "const express = require('express')\nconst app = express()\napp.get('/a', h\n`${'",
        "tests/test_a.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x(): ...\n",
    })
    out = tmp_path / "out.json"
    subprocess.run([sys.executable, "-I", str(Path(routes.__file__)), str(code), str(out)], check=True, cwd=tmp_path)
    result = json.loads(out.read_text())
    assert result["unread"] == ["bad.py"]
    assert not [r for r in result["routes"] if r["file"].startswith("tests/")]


def test_a_project_that_runs_from_inside_its_outermost_package(tmp_path):
    _write(tmp_path, {
        "site/__init__.py": "", "site/tasks/__init__.py": "", "site/tasks/models.py": "x = 1\n", "site/tasks/redis.py": "",
        "site/tasks/api.py": "from tasks.models import x\nfrom redis import Redis\n",
    })
    assert codemap.build(tmp_path)["uses"] == {"site/tasks/api.py": ["site/tasks/models.py"]}
