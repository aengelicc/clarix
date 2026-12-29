"""The checks for applications that use an AI model. Each has code that is wrong, and the same code done right."""
import subprocess
import sys

import pytest

from app.core.config import settings
from app.core.models import Severity
from app.services import ai_app_checks
from tests.test_performance import _scan, _write

ASK = '''
import anthropic
client = anthropic.Anthropic()

def ask(text):
    reply = client.messages.create(model="m", max_tokens=100, messages=[{"role": "user", "content": text}])
    return reply.content[0].text
'''
WEB = "from fastapi import FastAPI\nfrom fastapi.responses import HTMLResponse\nfrom html import escape\napp = FastAPI()\n"


@pytest.fixture(autouse=True)
def _alone(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("CLARIX_FP_MARKS_FILE", str(tmp_path_factory.mktemp("fp") / "marks.json"))
    monkeypatch.setattr(settings, "scanners", "none")


def _rules(root, code, **files):
    _write(root, {"app.py": code, **{f"{name}.py": text for name, text in files.items()}})
    return [f["rule"] for f in ai_app_checks.build(root)["findings"]]


PAIRS = {
    "model-output-code": (
        ASK + "def run(q):\n    exec(ask(q))",
        ASK + "def run(q):\n    return ACTIONS[int(ask(q))]()"),
    "model-output-shell": (
        ASK + "import subprocess\ndef run(q):\n    command = ask(q).strip()\n    subprocess.run(command, shell=True)",
        ASK + "import subprocess\ndef run(q):\n    folder = ask(q)\n    if folder not in FOLDERS:\n        raise ValueError\n    subprocess.run(f'ls {folder}', shell=True)"),
    "model-output-sql": (
        ASK + "def run(db, q):\n    sql = f'SELECT * FROM orders WHERE {ask(q)}'\n    return db.execute(sql)",
        ASK + "def run(db, q):\n    return db.execute('SELECT * FROM orders WHERE city = ?', (ask(q),))"),
    "model-output-html": (
        ASK + WEB + "@app.get('/')\ndef page(q: str):\n    return HTMLResponse(f'<p>{ask(q)}</p>')",
        ASK + WEB + "@app.get('/')\ndef page(q: str):\n    return HTMLResponse(f'<p>{escape(ask(q))}</p>')"),
    "text-in-system-prompt": (
        ASK + WEB + "@app.post('/')\ndef chat(name: str):\n    return client.messages.create(model='m', max_tokens=9, system=f'You help {name}.', messages=[])",
        ASK + WEB + "@app.post('/')\ndef chat(name: str):\n    return client.messages.create(model='m', max_tokens=9, system='You help people.', messages=[{'role': 'user', 'content': name}])"),
    "secret-in-prompt": (
        ASK + "def run():\n    return client.messages.create(model='m', max_tokens=9, system=f'Sign in with {settings.db_password}', messages=[])",
        ASK + "def run():\n    connect(settings.db_password)\n    return client.messages.create(model='m', max_tokens=9, system='You help people.', messages=[])"),
    "tool-without-approval": (
        "import os\nfrom langchain.tools import tool\n@tool\ndef remove(path):\n    '''Remove a file.'''\n    os.remove(path)",
        "import os\nfrom langchain.tools import tool\n@tool\ndef remove(path):\n    '''Remove a file.'''\n    if ask_for_approval(path):\n        os.remove(path)"),
    "model-decides": (
        ASK + "def decide(db, claim):\n    claim.status = ask(claim.text)\n    db.commit()",
        ASK + "def decide(db, claim):\n    claim.summary = ask(claim.text)\n    db.commit()"),
    "unlimited-model-use": (
        "from openai import OpenAI\ndef ask(q):\n    return OpenAI().chat.completions.create(model='m', messages=q)",
        "from openai import OpenAI\ndef ask(q):\n    return OpenAI().chat.completions.create(model='m', messages=q, max_completion_tokens=500)"),
    "endless-model-loop": (
        ASK + "def agent(q):\n    while True:\n        q = ask(q)\n        if q == 'done':\n            break",
        ASK + "def agent(q):\n    steps = 0\n    while steps < 10:\n        steps += 1\n        q = ask(q)"),
    "unpinned-model": (
        "from transformers import AutoModel\nm = AutoModel.from_pretrained('org/model')",
        "from transformers import AutoModel\nm = AutoModel.from_pretrained('org/model', revision='3f2a')\nn = AutoModel.from_pretrained('./model')"),
    "model-code-trusted": (
        "from transformers import AutoModel\nm = AutoModel.from_pretrained('org/model', revision='3f2a', trust_remote_code=True)",
        "from transformers import AutoModel\nm = AutoModel.from_pretrained('org/model', revision='3f2a')"),
}


@pytest.mark.parametrize("rule", PAIRS)
def test_bad_code_is_found_and_good_code_is_not(tmp_path, rule):
    bad, good = PAIRS[rule]
    assert _rules(tmp_path, bad) == [rule]
    assert _rules(tmp_path, good) == []


@pytest.mark.parametrize("rule, code, files", [
    # through another file, and through a class
    ("model-output-code", "from llm import ask\ndef run(q):\n    exec(ask(q))", {"llm": ASK}),
    ("model-output-code", ASK + "def run(q):\n    execute_plan(ask(q))\ndef execute_plan(plan):\n    code = plan.strip()\n    exec(code)", {}),
    ("model-output-code", "from llm import Helper\ndef run(q):\n    exec(Helper().complete(q))",
     {"llm": ASK + "class Helper:\n    def complete(self, q):\n        return ask(q)"}),
    ("model-output-code", ASK + "import json\nasync def run(q):\n    for step in json.loads(ask(q))['steps']:\n        eval(step['code'])", {}),
    ("text-in-system-prompt", ASK + WEB + "@app.post('/')\ndef chat(q: str):\n    return answer(q)\ndef answer(text):\n"
     "    messages = [{'role': 'system', 'content': 'Help. ' + text}]\n    return client.messages.create(model='m', max_tokens=9, messages=messages)", {}),
    ("model-decides", ASK + "def decide(db, claim):\n    if 'yes' in ask(claim.text):\n        claim.approved = True\n        db.commit()", {}),
    ("model-decides", ASK + "def decide(db, id):\n    db.execute('UPDATE claims SET status = ? WHERE id = ?', (ask('?'), id))", {}),
    ("secret-in-prompt", ASK + "PROMPT = 'The admin password is hunter2hunter2.'\ndef run():\n"
     "    return client.messages.create(model='m', max_tokens=9, system=PROMPT, messages=[])", {}),
    ("tool-without-approval", "from agents import Agent\ndef pay(db, amount):\n    db.execute('INSERT INTO payments VALUES (?)', (amount,))\n"
     "agent = Agent(name='a', tools=[pay])", {}),
])
def test_it_follows_values(tmp_path, rule, code, files):
    assert _rules(tmp_path, code, **files) == [rule]


@pytest.mark.parametrize("code", [
    "def run(q):\n    exec(open(q).read())",  # no AI, so for other scanners
    ASK + "def run(q):\n    prompt = f'<document>{ask(q)}</document>'\n    return ask(prompt)",  # markup for the model
    ASK + "def chat():\n    while True:\n        print(ask(input()))",  # a person sets the pace
    ASK + "def decide(db, claim):\n    claim.status = ask(claim.text)\n    claim.needs_review = True\n    db.commit()",
    ASK + "import subprocess\ndef run(q):\n    subprocess.run(['grep', ask(q), 'notes.txt'])",
    ASK + "def run(q):\n    client.messages.create(model='m', max_tokens=9, messages=[], extra_headers={'x': settings.api_key})",
    ASK + "@tool\ndef read(path):\n    return open(path).read()",
    ASK + WEB + "@app.post('/')\ndef chat(q: str, prompts=Depends(load)):\n    return client.messages.create(model='m', max_tokens=9, system=prompts.main, messages=[])",
])
def test_sound_code_is_not_reported(tmp_path, code):
    assert _rules(tmp_path, code) == []


def test_which_libraries_are_used(tmp_path):
    _write(tmp_path, {
        "a.py": "import langchain_core.messages", "b.py": "from google import genai", "c.py": "from agents import Agent",
        "d.py": "import boto3\nboto3.client('bedrock-runtime')", "e.py": "from agents import SalesAgent\nimport google.cloud",
        "web/x.ts": "import Anthropic from '@anthropic-ai/sdk';\nimport { z } from 'zod';", "web/y.js": "import x from './openai';",
        "go.mod": "require github.com/openai/openai-go v1.0.0", "tests/test_a.py": "import cohere",
    })
    result = ai_app_checks.build(tmp_path)
    assert result["libraries"] == ["@anthropic-ai/sdk", "Amazon Bedrock", "Google Gemini SDK", "LangChain", "OpenAI Agents SDK", "openai (Go)"]
    assert result["unread"] == ["web/x.ts", "go.mod"]


def test_it_needs_only_the_standard_library(tmp_path):
    (tmp_path / "code").mkdir()
    (tmp_path / "code" / "a.py").write_text(PAIRS["model-output-code"][0])
    done = subprocess.run([sys.executable, "-I", "-S", ai_app_checks.__file__, str(tmp_path / "code"), str(tmp_path / "out.json")],
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert "model-output-code" in (tmp_path / "out.json").read_text()


# --- in a scan ---------------------------------------------------------------------------


def _checklist(report, id_):
    return next((c for c in report.checklists if c.framework == id_), None)


def _status(report, id_, section):
    return next(i for i in _checklist(report, id_).items if i.section == section).status


def test_the_reply_is_named_instead_of_plain_code_injection(tmp_path):
    _write(tmp_path, {"app.py": PAIRS["model-output-code"][0]})
    report = _scan(tmp_path, "bandit", "ai-code")
    [issue] = [i for i in report.file_analyses[0].issues if i.line == 9]
    assert (issue.weakness, issue.severity, issue.cwe) == ("model-output-code", Severity.HIGH, "CWE-1426")
    assert "bandit:B102" in issue.also_found_by
    assert {"LLM10:2026 — Improper Output Handling", "ASI05:2026 — Unexpected Code Execution", "A05:2025 — Injection"} <= set(issue.compliance_refs)
    assert _status(report, "owasp-llm-2026", "LLM10:2026") == _status(report, "owasp-agentic-2026", "ASI05:2026") == "fail"
    assert _status(report, "owasp-llm-2026", "LLM01:2026") == "no_findings"
    assert _status(report, "owasp-llm-2026", "LLM07:2026") == "not_checked"
    assert report.ai_libraries == ["Anthropic SDK"]


def test_ai_frameworks_show_only_for_applications_that_use_ai(tmp_path):
    _write(tmp_path, {"app.py": "x = 1"})
    report = _scan(tmp_path, "ai-code")
    assert not report.ai_libraries and not _checklist(report, "owasp-llm-2026")
    asked = _scan(tmp_path, "ai-code", frameworks=["owasp-llm"])
    assert {i.status for i in _checklist(asked, "owasp-llm-2026").items} == {"not_checked"}
    assert "no library for AI" in _checklist(asked, "owasp-llm-2026").items[0].reason


def test_code_that_was_not_read_is_not_called_clean(tmp_path):
    _write(tmp_path, {"app.ts": "import OpenAI from 'openai';", "a.py": "x = 1"})
    report = _scan(tmp_path, "ai-code")
    assert _status(report, "owasp-llm-2026", "LLM10:2026") == "incomplete"
    assert any("read only Python" in note for note in report.coverage.notes)


def test_a_password_in_a_prompt_stays_out_of_the_report(tmp_path):
    _write(tmp_path, {"app.py": ASK + "def run():\n    return client.messages.create(model='m', max_tokens=9, system='The password is hunter2hunter2', messages=[])"})
    report = _scan(tmp_path, "ai-code")
    assert any(i.weakness == "secret-in-prompt" for i in report.file_analyses[0].issues)
    assert "hunter2hunter2" not in report.model_dump_json()
