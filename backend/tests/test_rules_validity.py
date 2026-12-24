"""Validate the built-in rules.json: patterns compile, stay fast, and actually
match the code they describe.
"""
import pytest

from app.services import rules_store
from app.services.scanner_common import scan_rules


def test_every_builtin_rule_pattern_is_valid_regex():
    rules = rules_store.get_all_rules()
    assert len(rules) >= 100, f"Expected >= 100 rules after the framework expansion, got {len(rules)}"
    for rule in rules:
        rules_store._validate_pattern(rule.pattern)


def test_no_pattern_contains_a_control_character():
    """A \\b typed as a real backspace compiles fine and can never match."""
    for rule in rules_store.get_all_rules():
        assert not any(ord(c) < 32 for c in rule.pattern), f"Control character in {rule.id}: {rule.pattern!r}"


def _hits(language: str, code: str) -> set[str]:
    return {
        issue.rule_id
        for scanner in ("security", "hipaa", "pci", "gdpr", "soc2", "owasp", "cis")
        for issue in scan_rules("f", language, code, scanner=scanner)
    }


@pytest.mark.parametrize("rule_id, language, code", [
    ("sec-danger-000", "Python", "x = eval(data)"),
    ("sec-danger-001", "Python", "exec(data)"),
    ("sec-danger-006", "Python", "input('x') eval"),
    ("sec-danger-009", "JavaScript", "const r = eval(code)"),
    ("sec-danger-009", "React JSX", "const r = eval(props.code)"),
    ("sec-danger-014", "TypeScript", "const r = eval(code)"),
    ("sec-danger-014", "React TSX", "const r = eval(props.code)"),
    ("sec-danger-020", "Shell", "eval $CMD"),
    ("sec-danger-020", "Bash", "eval $CMD"),
])
def test_eval_rules_match(rule_id, language, code):
    assert rule_id in _hits(language, code)


@pytest.mark.parametrize("code", ["model.eval()", "retrieval(x)", "self.exec(x)", "literal_eval(x)"])
def test_eval_rules_ignore_other_functions(code):
    assert not {"sec-danger-000", "sec-danger-001"} & _hits("Python", code)


SQL_RULES = {"hipaa-003", "owasp-008", "cis-015"}


@pytest.mark.parametrize("language, code", [
    ("Python", 'cur.execute(f"SELECT * FROM users WHERE id={uid}")'),
    ("Python", 'cur.execute("SELECT * FROM users WHERE id=" + uid)'),
    ("Python", 'q = "SELECT * FROM users WHERE id=" + uid'),
    ("Python", """cur.execute("DELETE FROM users WHERE name='%s'" % name)"""),
    ("Python", 'cur.execute("UPDATE users SET a={}".format(a))'),
    ("JavaScript", 'db.query("SELECT * FROM users WHERE id=" + req.params.id)'),
    ("JavaScript", "db.query(`SELECT * FROM users WHERE id=${id}`)"),
    ("Java", 'stmt.executeQuery("SELECT * FROM users WHERE id=" + id);'),
    ("PHP", 'mysqli_query($c, "SELECT * FROM users WHERE id=" . $_GET["id"]);'),
])
def test_sql_rules_flag_queries_built_from_strings(language, code):
    assert _hits(language, code) >= SQL_RULES


@pytest.mark.parametrize("code", [
    'cur.execute("SELECT * FROM users WHERE id=%s", (uid,))',
    'cur.execute("SELECT * FROM users WHERE id=?", (uid,))',
    'cur.execute("INSERT INTO t VALUES (%s, %d)", (a, b + c))',
    'cur.execute("SELECT a FROM b WHERE c=?", ("x" + y,))',
])
def test_sql_rules_accept_parameterized_queries(code):
    assert not SQL_RULES & _hits("Python", code)


def test_sql_rules_report_every_line():
    code = 'a = f"SELECT x FROM t WHERE id={i}"\n\nb = "DELETE FROM t WHERE id=" + i\n'
    assert [i.line for i in scan_rules("f", "Python", code, scanner="hipaa") if i.rule_id == "hipaa-003"] == [1, 3]


def test_shipped_rules_match_their_source_patterns():
    """rules.json is seeded from the scanner modules; a fix must reach both."""
    from app.services.cis_controls import CIS_PATTERNS
    from app.services.hipaa import HIPAA_PATTERNS
    from app.services.owasp_top10 import OWASP_PATTERNS
    from app.services.security import DANGEROUS_PATTERNS

    shipped = {r.id: r.pattern for r in rules_store.get_all_rules()}
    source = {f"sec-danger-{i:03d}": p[0] for i, p in enumerate(q for v in DANGEROUS_PATTERNS.values() for q in v)}
    for prefix, patterns in (("hipaa", HIPAA_PATTERNS), ("owasp", OWASP_PATTERNS), ("cis", CIS_PATTERNS)):
        source |= {f"{prefix}-{i:03d}": p[1] for i, p in enumerate(patterns)}
    assert {k: shipped.get(k) for k in source} == source


def test_all_seven_scanners_are_seeded():
    rules = rules_store.get_all_rules()
    scanners = {r.scanner for r in rules}
    expected = {"security", "hipaa", "pci", "gdpr", "soc2", "owasp", "cis"}
    assert scanners >= expected, f"Missing scanners: {expected - scanners}"


def test_every_rule_has_unique_id():
    rules = rules_store.get_all_rules()
    ids = [r.id for r in rules]
    assert len(ids) == len(set(ids)), f"Duplicate rule IDs: {[i for i in ids if ids.count(i) > 1]}"


def test_every_rule_has_required_fields():
    rules = rules_store.get_all_rules()
    for rule in rules:
        assert rule.name.strip(), f"Empty name on {rule.id}"
        assert rule.description.strip(), f"Empty description on {rule.id}"
        assert rule.recommendation.strip(), f"Empty recommendation on {rule.id}"
        assert rule.severity.value in {"critical", "high", "medium", "low", "info"}, (
            f"Bad severity on {rule.id}: {rule.severity}"
        )
