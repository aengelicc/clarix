"""The checks of an application's structure, on invented samples."""
import subprocess
import sys

import pytest

from app.core.config import settings
from app.core.models import Category, DesignReview, ProjectReport
from app.services import architecture, codemap, fp_store
from app.services.audit_report import build_audit_report
from app.services.compare import compare, findings
from app.services.fix_plan import build_plan
from tests.test_performance import _scan, _write


@pytest.fixture(autouse=True)
def _alone(monkeypatch):
    monkeypatch.delenv("CLARIX_FP_MARKS_FILE", raising=False)
    monkeypatch.setattr(settings, "scanners", "none")


def _shop(**more):
    """Twelve pages that use what is in `core`, as they should."""
    return {
        **{f"shop/web/page{n}.py": f"from shop.core.data{n % 4} import load" for n in range(12)},
        **{f"shop/core/data{n}.py": "def load(): ..." for n in range(4)},
        **{f"shop/{part}/__init__.py": "" for part in ("web", "core")}, "shop/__init__.py": "",
        **more,
    }


def _found(root, files, rule=None):
    _write(root, files)
    return [f for f in architecture.build(root)["findings"] if rule in (None, f["rule"])]


AGAINST = {"shop/core/mail.py": "import json\nfrom shop.web.page1 import render, STYLE"}


def test_an_import_against_the_usual_direction(tmp_path):
    [f] = _found(tmp_path, _shop(**AGAINST))
    assert (f["rule"], f["file"], f["line"], f["part"]) == ("wrong-way-dependency", "shop/core/mail.py", 2, "shop/core")
    assert f["imports"] == [{"file": "shop/web/page1.py", "line": 2, "names": ["render", "STYLE"], "part": "shop/web",
                             "usual": 12, "reason": None}]


def test_javascript_too(tmp_path):
    [f] = _found(tmp_path, {
        **{f"src/components/C{n}.jsx": "import { get } from '../lib/api';" for n in range(14)}, "src/lib/api.js": "",
        "src/lib/text.js": "// Words\nimport type { T } from '../components/C2';\nimport { LABELS as L } from '../components/C1';",
    })
    assert (f["file"], f["line"], f["imports"][0]["names"]) == ("src/lib/text.js", 3, ["LABELS"])


@pytest.mark.parametrize("files", [
    {},
    {f"shop/core/more{n}.py": f"import shop.web.page{n}" for n in range(3)} | {f"shop/web/page{n}.py": "" for n in range(4, 12)},  # no clear direction
    {"shop/core/mail.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from shop.web.page1 import Page"},
    {"shop/core/mail.py": "from shop.web.errors import Refused", "shop/web/errors.py": "class Refused(Exception): ..."},
    {"tests/core/test_mail.py": "from shop.web.page1 import render", "shop/core/tests/test_a.py": "import shop.web.page1"},
    {"shop/core/migrations/a.py": "import shop.web.page1"},
])
def test_sound_code_is_not_reported(tmp_path, files):
    assert _found(tmp_path, _shop(**files)) == []


def test_small_applications_get_no_advice(tmp_path):
    _write(tmp_path, {**{f"web/p{n}.py": "import core.a" for n in range(9)}, "core/a.py": "", "core/b.py": "import web.p1"})
    result = architecture.build(tmp_path)
    assert result["findings"] == [] and not result["summary"]["judged"]


@pytest.mark.parametrize("change, source", [
    ({"shop/core/mail.py": "# On purpose: the page is the only place that knows the style.\nimport shop.web.page1"}, "shop/core/mail.py"),
    ({"shop/core/mail.py": "import shop.web.page1",
      "shop/web/page1.py": '"""A page.\n\nIt must run standalone, so it uses only the standard library."""'}, "shop/web/page1.py"),
])
def test_a_stated_reason_is_quoted(tmp_path, change, source):
    [f] = _found(tmp_path, _shop(**change))
    assert f["reason"]["file"] == source


def test_parts_in_a_circle(tmp_path):
    parts = ("orders", "billing", "accounts")
    files = {f"{part}/m{n}.py": f"import {parts[(i + 1) % 3]}.m{n}" for i, part in enumerate(parts) for n in range(6)}
    [f] = _found(tmp_path, files, "part-circle")
    assert f["parts"] == sorted(parts) and [s["imports"] for s in f["steps"]] == [6, 6, 6]


def test_a_file_that_everything_goes_through(tmp_path):
    parts = {f"parts/p{n}.py": "" for n in range(16)}
    users = {f"users/u{n}.py": "import everything" for n in range(16)}
    files = {**parts, **users, "everything.py": "\n".join(f"import parts.p{n}" for n in range(16))}
    [f] = _found(tmp_path, files)
    assert (f["rule"], f["file"], f["used_by"], f["uses"]) == ("hub-file", "everything.py", 16, 16)
    (tmp_path / "everything.py").write_text("x = 1")  # used a lot, but depends on nothing
    assert _found(tmp_path, {}) == []


def test_settings_read_all_over(tmp_path):
    home = {"shop/config.py": "import os\nA = os.getenv('A')\nB = os.environ['B']\nC = os.environ.get('C')"}
    files = _shop(**home, **{f"shop/web/page{n}.py": "import os\n\nX = os.getenv('X')" for n in range(5)},
                  **{"shop/web/page7.py": "import os\nos.environ['X'] = '1'"})
    [f] = _found(tmp_path, files)
    assert (f["rule"], f["file"], f["files"]) == ("scattered-settings", "shop/config.py", 5)
    assert f["places"][0] == {"file": "shop/web/page0.py", "line": 3}
    (tmp_path / "shop/config.py").unlink()  # without a settings file there is no pattern to break
    assert _found(tmp_path, {}) == []


def _api(direct):
    route = "from fastapi import APIRouter\nfrom store.items import find\nrouter = APIRouter()\n@router.get('/{n}')\ndef {n}(session):\n    return {body}\n"
    names = [f"r{n}" for n in range(12)]
    return {
        **{f"api/{n}.py": route.replace("{n}", n).replace("{body}", "session.execute('SELECT 1')" if n in direct else "find()") for n in names},
        "store/items.py": "def find(session):\n    return session.execute('SELECT 1')", "a.py": "", "b.py": "", "c.py": "",
    }


def test_a_route_that_skips_a_layer(tmp_path):
    [f] = _found(tmp_path, _api({"r3"}))
    assert (f["rule"], f["file"], f["line"], f["through"], f["example"]) == ("skipped-layer", "api/r3.py", 6, 11, "store/items.py")
    assert _found(tmp_path, _api({"r1", "r2", "r3", "r4", "r5"})) == []  # then it is the pattern


def test_an_incomplete_map_is_said(tmp_path):
    _write(tmp_path, {**{f"src/deep/pkg/m{n}.py": "" for n in range(3)}, "src/deep/pkg/__init__.py": "",
                      "main.py": "import pkg.m1\nimport requests.sessions\nimport json.decoder\nfrom pkg.m2 import x"})
    assert codemap.read(tmp_path).missed == 2
    assert DesignReview(files=20, judged=True, links=30, missed=10).incomplete
    assert not DesignReview(files=20, judged=True, links=300, missed=10).incomplete


def test_findings_reach_the_reports_and_can_be_marked_as_intended(tmp_path):
    _write(tmp_path, _shop(**AGAINST))
    before = _scan(tmp_path, "architecture", "codemap")
    assert before.design_review.judged and before.design_review.files == 20
    [issue] = findings(before)
    assert issue.category == Category.ARCHITECTURE and issue.line_hash and issue.other_places[0].file == "shop/web/page1.py"
    assert "Move render and STYLE into shop/core" in issue.recommendation
    assert before.overall_risk_score == 0 and before.security_findings == []
    assert ProjectReport.model_validate_json(before.model_dump_json()) == before
    [task] = build_plan(before).tasks
    assert task.title == issue.design.title and task.steps == issue.design.steps and task.effort == "small"
    page = build_audit_report(before)
    assert "<strong>0 open findings</strong>" in page and issue.design.title in page.split("Speed and structure")[1]

    fp_store.add_mark(issue.file, rule_id=issue.rule_id, line_hash=issue.line_hash, reason="One style for all")
    marked = _scan(tmp_path, "architecture")
    assert findings(marked) == [] and marked.coverage.suppressed[0].reason == "One style for all"
    fp_store.remove_mark(fp_store.list_marks()[0]["id"])
    (tmp_path / "shop/core/mail.py").write_text("import json")
    assert [f.issue.weakness for f in compare(before, _scan(tmp_path, "architecture")).fixed] == ["wrong-way-dependency"]


def test_it_runs_as_a_program_with_only_the_standard_library(tmp_path):
    done = subprocess.run([sys.executable, "-I", "-S", architecture.__file__, "--version"], capture_output=True, text=True, cwd=tmp_path)
    assert done.stdout.strip() == "1.0", done.stderr
