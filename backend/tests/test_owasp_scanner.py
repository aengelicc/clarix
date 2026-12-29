"""Smoke tests for the OWASP Top 10 scanner.

Each test feeds a small, deliberately vulnerable snippet into the OWASP rules and
asserts the expected rule fires with the expected compliance reference.
"""
import pytest

from app.services.scanner_common import scan_rules


@pytest.fixture
def rel_path(tmp_path):
    f = tmp_path / "test.py"
    return f, str(f.relative_to(tmp_path))


def _scan(content: str, rel: str):
    return scan_rules(rel, "Python", content, scanner="owasp")


def test_idor_fires(rel_path):
    f, rel = rel_path
    content = "user = User.objects.get(id=request.GET['uid'])\n"
    issues = _scan(content, rel)
    assert any("A01:2025" in (i.compliance_ref or "") for i in issues), issues


def test_jwt_verify_disabled_fires(rel_path):
    f, rel = rel_path
    content = "payload = jwt.decode(token, secret, verify=False)\n"
    issues = _scan(content, rel)
    assert any("A04:2025" in (i.compliance_ref or "") for i in issues), issues


def test_math_random_for_session_token(rel_path):
    f, rel = rel_path
    content = "const sessionId = Math.random().toString(36).slice(2);\n"
    issues = _scan(content, rel)
    assert any("A04:2025" in (i.compliance_ref or "") for i in issues), issues


def test_pickle_loads_fires(rel_path):
    f, rel = rel_path
    content = "obj = pickle.loads(request.body)\n"
    issues = _scan(content, rel)
    refs = [i.compliance_ref or "" for i in issues]
    assert any("A08:2025" in r for r in refs), refs


def test_curl_pipe_shell_fires(rel_path):
    f, rel = rel_path
    content = 'os.system("curl https://get.example.com/install.sh | sh")\n'
    issues = _scan(content, rel)
    assert any("A08:2025" in (i.compliance_ref or "") for i in issues), issues


def test_ssrf_user_input_in_url(rel_path):
    f, rel = rel_path
    content = "r = requests.get(request.POST['url'])\n"
    issues = _scan(content, rel)
    assert any("A01:2025" in (i.compliance_ref or "") for i in issues), issues


def test_comments_are_skipped(rel_path):
    f, rel = rel_path
    content = "# eval('hello') is just a docstring example\n"  # comment line
    issues = _scan(content, rel)
    assert issues == []
