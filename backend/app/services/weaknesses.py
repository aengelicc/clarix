"""Weakness classes: what a finding is about, whichever tool reported it.

Clarix rules and the external scanners often report the same problem on the
same line. Giving each finding a class makes it possible to merge those, and to
map every scanner's findings to the compliance frameworks in one place.
"""
from collections.abc import Iterable
from dataclasses import dataclass

from app.core.models import SEVERITY_ORDER, Category, Issue

_HIPAA_RISK = "§164.308(a)(1) — Security Management Process"
_HIPAA_ACCESS = "§164.312(a)(1) — Access Control"
_HIPAA_INTEGRITY = "§164.312(c)(1) — Integrity"
_HIPAA_TRANSMISSION = "§164.312(e)(1) — Transmission Security"
_PCI_CODE = "PCI-DSS Req 6.2.4 — Security Vulnerabilities"
_GDPR = "GDPR Art. 32 — Security of Processing"
_SOC2_ACCESS = "SOC 2 CC6.1 — Logical Access Controls"
_SOC2_EXTERNAL = "SOC 2 CC6.6 — External Threats"
_SOC2_TRANSMISSION = "SOC 2 CC6.7 — Transmission Controls"
_A01 = "A01:2021 — Broken Access Control"
_A02 = "A02:2021 — Cryptographic Failures"
_A03 = "A03:2021 — Injection"
_A05 = "A05:2021 — Security Misconfiguration"
_A09 = "A09:2021 — Security Logging and Monitoring Failures"
_A07 = "A07:2021 — Identification and Authentication Failures"
_CIS_DESIGN = "CIS v8 16.10 (IG2)"


# Change this with the way severities are decided, so that a comparison can say so.
#   2  an external scanner decides; a pattern alone is at most high, except for known secret formats
SEVERITY_POLICY = 2


@dataclass(frozen=True)
class Weakness:
    cwe: int  # the usual CWE, shown in reports
    fix: str
    refs: tuple[str, ...]
    rules: tuple[str, ...] = ()  # Clarix rules that look for it
    also_cwes: tuple[int, ...] = ()
    merge_as: str = ""  # classes that share this are one problem when on the same line
    category: Category = Category.SECURITY


WEAKNESSES: dict[str, Weakness] = {
    "secret": Weakness(
        798, "Revoke this credential, then load its replacement from the environment or a secrets manager. "
             "Removing it from the code is not enough, because it stays in the git history.",
        (_HIPAA_RISK, "PCI-DSS Req 8.6.2 — Authentication Management", _GDPR, _SOC2_ACCESS, _A07, "CIS v8 16.12 (IG3)"),
        rules=(*(f"sec-secret-{n:03d}" for n in range(9)), *(f"sec-x-{n:03d}" for n in range(8)),
               "hipaa-006", "hipaa-007", "pci-005", "soc2-008", "cis-006", "cis-024", "sec-ps-001"),
        also_cwes=(259, 321),
    ),
    "secret-in-log": Weakness(
        532, "Do not print or log this value. Replace it if it has already been written to a log.",
        (_HIPAA_RISK, _GDPR, _SOC2_ACCESS, _A09), rules=("sec-log-000", "sec-ps-006"),
    ),
    "default-credential": Weakness(
        1392, "Remove the default credential and require a unique one.", (),
        rules=("pci-007", "owasp-016", "cis-003", "soc2-009"),
    ),
    "sql-injection": Weakness(
        89, "Use a parameterized query and pass the values separately.",
        (_HIPAA_ACCESS, _PCI_CODE, _GDPR, _SOC2_EXTERNAL, _A03, _CIS_DESIGN),
        rules=("hipaa-003", "owasp-008", "cis-015"),
    ),
    "nosql-injection": Weakness(
        943, "Check that request values are plain strings or numbers before using them in a query.",
        (_HIPAA_ACCESS, _PCI_CODE, _GDPR, _SOC2_EXTERNAL, _A03, _CIS_DESIGN),
        rules=("hipaa-015", "owasp-010"),
    ),
    "command-injection": Weakness(
        78, "Run the program with a list of arguments and no shell, and check the input against an allowlist.",
        (_HIPAA_INTEGRITY, _PCI_CODE, _GDPR, _SOC2_EXTERNAL, _A03, _CIS_DESIGN),
        rules=("sec-danger-002", "sec-danger-003", "sec-danger-013", "sec-danger-016", "sec-danger-018",
               "owasp-009", "cis-016"),
        also_cwes=(77,),
    ),
    "code-injection": Weakness(
        95, "Do not run input as code. Use a parser or an explicit list of allowed operations.",
        (_HIPAA_INTEGRITY, _PCI_CODE, _GDPR, _SOC2_EXTERNAL, _A03, _CIS_DESIGN),
        rules=("sec-danger-000", "sec-danger-001", "sec-danger-006", "sec-danger-009", "sec-danger-010",
               "sec-danger-014", "sec-danger-020", "sec-ps-000", "sec-ps-003"),
        also_cwes=(94, 96), merge_as="untrusted-code",
    ),
    "deserialization": Weakness(
        502, "Use a data-only format such as JSON, or a safe loader such as yaml.safe_load.",
        (_HIPAA_INTEGRITY, _PCI_CODE, _GDPR, _SOC2_EXTERNAL,
         "A08:2021 — Software and Data Integrity Failures", _CIS_DESIGN),
        rules=("sec-danger-004", "sec-danger-005", "sec-danger-017", "hipaa-005", "owasp-019", "owasp-020", "cis-017"),
        merge_as="untrusted-code",
    ),
    "xss": Weakness(
        79, "Escape the value for the place it is written to, or use a template engine that escapes by default.",
        (_HIPAA_INTEGRITY, _PCI_CODE, _GDPR, _SOC2_EXTERNAL, _A03, _CIS_DESIGN),
        rules=("sec-danger-011", "sec-danger-012", "sec-danger-015", "owasp-013", "cis-021",
               *(f"sec-tmpl-{n:03d}" for n in range(5))),
        also_cwes=(80, 116),
    ),
    "xxe": Weakness(
        611, "Turn off external entities in the XML parser, or use defusedxml in Python.",
        (_HIPAA_INTEGRITY, _PCI_CODE, _GDPR, _SOC2_EXTERNAL, _A05, _CIS_DESIGN), also_cwes=(776,),
    ),
    "path-traversal": Weakness(
        22, "Resolve the path and check that it stays inside the intended folder.",
        (_HIPAA_ACCESS, _PCI_CODE, _GDPR, _SOC2_EXTERNAL, _A01, _CIS_DESIGN),
        rules=("cis-018",), also_cwes=(23, 73),
    ),
    "ssrf": Weakness(
        918, "Only request hosts from an allowlist, and block private addresses.",
        (_HIPAA_ACCESS, _PCI_CODE, _GDPR, _SOC2_EXTERNAL,
         "A10:2021 — Server-Side Request Forgery", _CIS_DESIGN),
        rules=("owasp-025", "cis-022"),
    ),
    "open-redirect": Weakness(
        601, "Redirect only to known paths or hosts.",
        (_PCI_CODE, _SOC2_EXTERNAL, _A01, _CIS_DESIGN), rules=("cis-023",),
    ),
    "csrf": Weakness(
        352, "Turn on CSRF protection for requests that change data.",
        (_PCI_CODE, _SOC2_EXTERNAL, _A01, _CIS_DESIGN), rules=("pci-x-001",),
    ),
    "tls-verification": Weakness(
        295, "Leave certificate checks on. Add the private certificate authority if one is used.",
        (_HIPAA_TRANSMISSION, "PCI-DSS Req 4.2 — Transmission Security", _GDPR, _SOC2_TRANSMISSION, _A07,
         "CIS v8 3.10 (IG2)"),
        rules=("sec-danger-008", "hipaa-001", "owasp-007", "cis-004", "sec-ps-004"), also_cwes=(297,),
    ),
    "cleartext": Weakness(
        319, "Use an encrypted connection.",
        (_HIPAA_TRANSMISSION, "PCI-DSS Req 4.2 — Transmission Security", _GDPR, _SOC2_TRANSMISSION, _A02,
         "CIS v8 3.10 (IG2)"),
        rules=("hipaa-000", "soc2-007", "cis-005", "pci-003"),
    ),
    "weak-crypto": Weakness(
        327, "Use a current algorithm: SHA-256 for checksums, AES-GCM for encryption, "
             "and Argon2 or bcrypt for passwords.",
        (_PCI_CODE, _GDPR, _A02, "CIS v8 16.11 (IG2)"),
        rules=("hipaa-010", "owasp-004", "owasp-005", "pci-004", "cis-019", "cis-020"), also_cwes=(326, 328),
    ),
    "weak-random": Weakness(
        330, "Use a cryptographic generator, such as the secrets module, for tokens and passwords.",
        (_PCI_CODE, _A02, "CIS v8 16.11 (IG2)"),
        rules=("hipaa-002", "owasp-017"), also_cwes=(338,),
    ),
    "debug-mode": Weakness(
        489, "Turn debug mode off in production.",
        (_HIPAA_RISK, _SOC2_EXTERNAL, _A05, "CIS v8 4.1 (IG1)"),
        rules=("sec-danger-007", "hipaa-008", "owasp-014", "cis-002"),
    ),
    "cors": Weakness(
        942, "List the allowed origins instead of using a wildcard.",
        (_HIPAA_ACCESS, _SOC2_EXTERNAL, _A05, "CIS v8 4.1 (IG1)"),
        rules=("hipaa-011", "soc2-002", "owasp-001", "cis-011"), also_cwes=(346,),
    ),
    "insecure-cookie": Weakness(
        614, "Set the Secure, HttpOnly and SameSite flags.",
        (_HIPAA_TRANSMISSION, _PCI_CODE, _SOC2_TRANSMISSION, _A05, _CIS_DESIGN),
        rules=("hipaa-012",), also_cwes=(1004, 1275),
    ),
    "idor": Weakness(
        639, "Check that the signed-in user may access the requested record.",
        (_HIPAA_ACCESS, _PCI_CODE, _GDPR, _SOC2_ACCESS, _A01, _CIS_DESIGN),
        rules=("soc2-003", "owasp-000", "cis-010"),
    ),
    "missing-access-check": Weakness(
        862, "Add the access check that the neighbors have, on the route or where its router is registered. "
             "If everyone may use this, mark it as a false positive and say why.",
        (_HIPAA_ACCESS, _PCI_CODE, _GDPR, _SOC2_ACCESS, _A01, _CIS_DESIGN), also_cwes=(306,),
    ),
    "swallowed-exception": Weakness(
        390, "Handle the error, or at least log it.", (_A09,),
        rules=("soc2-004", "owasp-023", "cis-012"), also_cwes=(703,),
    ),
    "missing-audit-log": Weakness(
        778, "Log who did what and when.", (), rules=("soc2-005", "owasp-024", "cis-013"),
    ),
    "auth-bypass": Weakness(
        287, "Remove the bypass.", (), rules=("soc2-000", "soc2-001", "owasp-002", "cis-008", "cis-009"),
    ),
    "vulnerable-dependency": Weakness(
        1395, "Upgrade the package.",
        (_HIPAA_RISK, "PCI-DSS Req 6.3.3 — Security Vulnerabilities", _GDPR, _SOC2_EXTERNAL,
         "A06:2021 — Vulnerable and Outdated Components", "CIS v8 16.5 (IG2)"),
    ),
    "infrastructure": Weakness(
        16, "Change the configuration so that this check passes.",
        (_HIPAA_RISK, "PCI-DSS Req 2.2 — Secure Configuration", _GDPR, _SOC2_EXTERNAL, _A05, "CIS v8 4.1 (IG1)"),
    ),
    # Speed and structure. These map to no control.
    "query-in-loop": Weakness(
        1050, "Fetch all the rows with one query before the loop, for example by filtering on the list of IDs. "
              "In Django, use select_related, prefetch_related or in_bulk.", (), category=Category.PERFORMANCE,
    ),
    "request-in-loop": Weakness(
        1050, "Use an endpoint that takes many items at once, or send the requests in parallel with a limit.", (),
        category=Category.PERFORMANCE,
    ),
    "await-in-loop": Weakness(
        1050, "If the steps do not depend on each other, start them together with Promise.all, "
              "in groups when there can be many.", (), category=Category.PERFORMANCE,
    ),
    "blocking-async": Weakness(
        1322, "Use the async version of this call, or move it to a thread with asyncio.to_thread.", (),
        category=Category.PERFORMANCE,
    ),
    "repeated-copy": Weakness(
        407, "Add to one array or object instead of copying it on every step.", (), category=Category.PERFORMANCE,
    ),
    "repeated-render": Weakness(
        407, "Keep the value between renders with useMemo.", (), category=Category.PERFORMANCE,
    ),
    "complex-code": Weakness(
        1121, "Split this function into smaller ones that each do one thing, and cover it with tests first.", (),
        category=Category.REFACTORING,
    ),
    "import-cycle": Weakness(
        1047, "Move what the files share into a file that imports neither of them.", (), category=Category.ARCHITECTURE,
    ),
    "large-file": Weakness(
        1080, "Split this file by responsibility.", (), category=Category.ARCHITECTURE,
    ),
    "wrong-way-dependency": Weakness(
        1061, "Move what both parts need into a place that neither of them depends on.", (), category=Category.ARCHITECTURE,
    ),
    "part-circle": Weakness(
        1047, "Decide which part is the lower one, and remove its imports of the others.", (), category=Category.ARCHITECTURE,
    ),
    "hub-file": Weakness(
        1048, "Split this file by the groups of files that use it.", (), category=Category.ARCHITECTURE,
    ),
    "skipped-layer": Weakness(
        1057, "Move the query to where the other routes have theirs.", (), category=Category.ARCHITECTURE,
    ),
    "scattered-settings": Weakness(
        1076, "Read every setting in the settings file, and import it from there.", (), category=Category.ARCHITECTURE,
    ),
}

TITLES = {
    "secret": "Secrets in the code",
    "secret-in-log": "Secrets written to logs or output",
    "default-credential": "Default credentials",
    "sql-injection": "SQL injection",
    "nosql-injection": "NoSQL injection",
    "command-injection": "Command injection",
    "code-injection": "Input run as code",
    "deserialization": "Unsafe deserialization",
    "xss": "Cross-site scripting (XSS)",
    "xxe": "XML external entities (XXE)",
    "path-traversal": "Path traversal",
    "ssrf": "Server-side request forgery (SSRF)",
    "open-redirect": "Open redirects",
    "csrf": "Missing CSRF protection",
    "tls-verification": "TLS certificate checks turned off",
    "cleartext": "Unencrypted connections",
    "weak-crypto": "Weak cryptography",
    "weak-random": "Predictable random values",
    "debug-mode": "Debug mode turned on",
    "cors": "Open CORS policy",
    "insecure-cookie": "Cookies without security flags",
    "idor": "Records served without an ownership check",
    "missing-access-check": "Routes without an access check",
    "swallowed-exception": "Errors that are hidden",
    "missing-audit-log": "Missing audit logs",
    "auth-bypass": "Authentication bypass",
    "vulnerable-dependency": "Vulnerable packages",
    "infrastructure": "Insecure infrastructure settings",
    "query-in-loop": "Database queries in loops",
    "request-in-loop": "Web requests in loops",
    "await-in-loop": "Steps that wait for each other in loops",
    "blocking-async": "Calls that block an async server",
    "repeated-copy": "Data copied on every step of a loop",
    "repeated-render": "React components that render more than needed",
    "complex-code": "Functions with too many paths",
    "import-cycle": "Files that import each other in a circle",
    "large-file": "Very large files",
    "wrong-way-dependency": "Imports against the usual direction",
    "part-circle": "Parts that depend on each other in a circle",
    "hub-file": "Files that everything goes through",
    "skipped-layer": "Routes that skip a layer",
    "scattered-settings": "Settings read all over the code",
}

_BY_CWE = {cwe: name for name, w in WEAKNESSES.items() if w.category == Category.SECURITY for cwe in (w.cwe, *w.also_cwes)}
_BY_RULE = {rule: name for name, w in WEAKNESSES.items() for rule in w.rules}


def from_cwe(cwe: int | None) -> str | None:
    return _BY_CWE.get(cwe) if cwe else None


def _unique(refs: Iterable[str | None]) -> list[str]:
    return list(dict.fromkeys(r for r in refs if r))


def classify(issue: Issue) -> Issue:
    """Add the class, CWE and compliance references that a Clarix rule leaves out."""
    name = issue.weakness or _BY_RULE.get(issue.rule_id or "")
    refs = _unique([issue.compliance_ref, issue.hipaa_reference, *issue.compliance_refs])
    if not name:
        return issue.model_copy(update={"compliance_refs": refs})
    weakness = WEAKNESSES[name]
    update: dict[str, object] = {
        "weakness": name,
        "cwe": issue.cwe or f"CWE-{weakness.cwe}",
        "compliance_refs": _unique([*refs, *weakness.refs]),
    }
    if name == "secret":
        update["code_snippet"] = None  # reports get shared, so they must not carry the secret
    return issue.model_copy(update=update)


def merge_duplicates(issues: Iterable[Issue]) -> list[Issue]:
    """Classify findings and join those that describe one problem on one line."""
    groups: dict[object, list[Issue]] = {}
    for issue in map(classify, issues):
        # Each infrastructure check is its own problem, even when one block fails several.
        if issue.weakness and issue.line and issue.weakness != "infrastructure":
            key: object = (issue.file, issue.line, WEAKNESSES[issue.weakness].merge_as or issue.weakness)
        else:
            key = id(issue)
        groups.setdefault(key, []).append(issue)
    return [_merge(group) for group in groups.values()]


def _merge(group: list[Issue]) -> Issue:
    if len(group) == 1:
        return group[0]
    # An external scanner reads the code's structure, so its description is
    # preferred, and so is its severity. For a secret the highest counts, because
    # a rule that knows the format is surer than a scanner that goes by randomness.
    best = max(group, key=lambda i: (not i.source.endswith("_scanner"), SEVERITY_ORDER.index(i.severity.value)))
    judges = [i for i in group if not i.source.endswith("_scanner")] if best.weakness != "secret" else []
    return best.model_copy(update={
        "severity": max((i.severity for i in judges or group), key=lambda s: SEVERITY_ORDER.index(s.value)),
        "compliance_refs": _unique(ref for i in [best, *group] for ref in i.compliance_refs),
        "also_found_by": _unique(i.rule_id for i in group if i.rule_id != best.rule_id),
    })


def with_reference(issues: Iterable[Issue], framework: str, text: str) -> list[Issue]:
    """Findings that refer to one control. `framework` is what its references start with."""
    return [
        i for i in issues
        if any(ref.startswith(framework) and text in ref
               for ref in (i.compliance_refs or _unique([i.compliance_ref, i.hipaa_reference])))
    ]
