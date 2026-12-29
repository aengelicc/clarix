"""Smoke tests for the CIS Critical Security Controls scanner."""
import pytest

from app.services.scanner_common import scan_rules


@pytest.fixture
def rel_path(tmp_path):
    f = tmp_path / "test.py"
    return str(f.relative_to(tmp_path))


def _scan(content: str, rel: str):
    return scan_rules(rel, "Python", content, scanner="cis")


def test_weak_hash_fires(rel_path):
    content = "digest = hashlib.md5(b'data').hexdigest()\n"
    issues = _scan(content, rel_path)
    assert any("CIS v8.1 16" in (i.compliance_ref or "") for i in issues), issues


def test_pickle_loads_fires(rel_path):
    content = "data = pickle.loads(buf)\n"
    issues = _scan(content, rel_path)
    assert any("CIS v8.1 16" in (i.compliance_ref or "") for i in issues), issues


def test_path_traversal_concat_fires(rel_path):
    content = "with open('/var/data/' + filename, 'r') as f: data = f.read()\n"
    issues = _scan(content, rel_path)
    assert any("CIS v8.1 16" in (i.compliance_ref or "") for i in issues), issues


def test_open_redirect_fires(rel_path):
    content = "return redirect(request.GET['next'])\n"
    issues = _scan(content, rel_path)
    assert any("CIS v8.1 16" in (i.compliance_ref or "") for i in issues), issues


def test_silent_except_multiline(rel_path):
    # Multi-line pattern: must fire even though 'except' and 'pass' are on different lines.
    content = "try:\n    risky()\nexcept Exception:\n    pass\n"
    issues = _scan(content, rel_path)
    assert any("CIS v8.1 8" in (i.compliance_ref or "") for i in issues), issues


def test_privileged_op_without_audit_multiline(rel_path):
    content = "def delete_user(user_id):\n    User.objects.filter(id=user_id).delete()\n"
    issues = _scan(content, rel_path)
    assert any("CIS v8.1 8" in (i.compliance_ref or "") for i in issues), issues
