"""Weakness classes: what a finding is about, whichever tool reported it.

Clarix rules and the external scanners often report the same problem on the
same line. Giving each finding a class makes it possible to merge those, and to
map every scanner's findings to the compliance frameworks in one place.
"""
from collections.abc import Iterable
from dataclasses import dataclass

from app.core.models import SEVERITY_ORDER, Category, Issue
from app.services.frameworks import current_ref, general_refs

# Change this with the way severities are decided, so that a comparison can say so.
#   2  an external scanner decides; a pattern alone is at most high, except for known secret formats
SEVERITY_POLICY = 2


@dataclass(frozen=True)
class Weakness:
    cwe: int  # the usual CWE, shown in reports
    fix: str
    rules: tuple[str, ...] = ()  # Clarix rules that look for it
    also_cwes: tuple[int, ...] = ()
    merge_as: str = ""  # classes that share this are one problem when on the same line
    category: Category = Category.SECURITY


WEAKNESSES: dict[str, Weakness] = {
    "secret": Weakness(
        798, "Revoke this credential, then load its replacement from the environment or a secrets manager. "
             "Removing it from the code is not enough, because it stays in the git history.",
        rules=(*(f"sec-secret-{n:03d}" for n in range(9)), *(f"sec-x-{n:03d}" for n in range(8)),
               "hipaa-006", "hipaa-007", "pci-005", "soc2-008", "cis-006", "cis-024", "sec-ps-001"),
        also_cwes=(259, 321),
    ),
    "secret-in-log": Weakness(
        532, "Do not print or log this value. Replace it if it has already been written to a log.", rules=("sec-log-000", "sec-ps-006"),
    ),
    "default-credential": Weakness(
        1392, "Remove the default credential and require a unique one.",
        rules=("pci-007", "owasp-016", "cis-003", "soc2-009"),
    ),
    "sql-injection": Weakness(
        89, "Use a parameterized query and pass the values separately.",
        rules=("hipaa-003", "owasp-008", "cis-015"),
    ),
    "nosql-injection": Weakness(
        943, "Check that request values are plain strings or numbers before using them in a query.",
        rules=("hipaa-015", "owasp-010"),
    ),
    "command-injection": Weakness(
        78, "Run the program with a list of arguments and no shell, and check the input against an allowlist.",
        rules=("sec-danger-002", "sec-danger-003", "sec-danger-013", "sec-danger-016", "sec-danger-018",
               "owasp-009", "cis-016"),
        also_cwes=(77,),
    ),
    "code-injection": Weakness(
        95, "Do not run input as code. Use a parser or an explicit list of allowed operations.",
        rules=("sec-danger-000", "sec-danger-001", "sec-danger-006", "sec-danger-009", "sec-danger-010",
               "sec-danger-014", "sec-danger-020", "sec-ps-000", "sec-ps-003"),
        also_cwes=(94, 96), merge_as="untrusted-code",
    ),
    "deserialization": Weakness(
        502, "Use a data-only format such as JSON, or a safe loader such as yaml.safe_load.",
        rules=("sec-danger-004", "sec-danger-005", "sec-danger-017", "hipaa-005", "owasp-019", "owasp-020", "cis-017"),
        merge_as="untrusted-code",
    ),
    "xss": Weakness(
        79, "Escape the value for the place it is written to, or use a template engine that escapes by default.",
        rules=("sec-danger-011", "sec-danger-012", "sec-danger-015", "owasp-013", "cis-021",
               *(f"sec-tmpl-{n:03d}" for n in range(5))),
        also_cwes=(80, 116),
    ),
    "xxe": Weakness(
        611, "Turn off external entities in the XML parser, or use defusedxml in Python.", also_cwes=(776,),
    ),
    "path-traversal": Weakness(
        22, "Resolve the path and check that it stays inside the intended folder.",
        rules=("cis-018",), also_cwes=(23, 73),
    ),
    "ssrf": Weakness(
        918, "Only request hosts from an allowlist, and block private addresses.",
        rules=("owasp-025", "cis-022"),
    ),
    "open-redirect": Weakness(
        601, "Redirect only to known paths or hosts.", rules=("cis-023",),
    ),
    "csrf": Weakness(
        352, "Turn on CSRF protection for requests that change data.", rules=("pci-x-001",),
    ),
    "tls-verification": Weakness(
        295, "Leave certificate checks on. Add the private certificate authority if one is used.",
        rules=("sec-danger-008", "hipaa-001", "owasp-007", "cis-004", "sec-ps-004"), also_cwes=(297,),
    ),
    "cleartext": Weakness(
        319, "Use an encrypted connection.",
        rules=("hipaa-000", "soc2-007", "cis-005", "pci-003"),
    ),
    "weak-crypto": Weakness(
        327, "Use a current algorithm: SHA-256 for checksums, AES-GCM for encryption, "
             "and Argon2 or bcrypt for passwords.",
        rules=("hipaa-010", "owasp-004", "owasp-005", "pci-004", "cis-019", "cis-020"), also_cwes=(326, 328),
    ),
    "weak-random": Weakness(
        330, "Use a cryptographic generator, such as the secrets module, for tokens and passwords.",
        rules=("hipaa-002", "owasp-017"), also_cwes=(338,),
    ),
    "debug-mode": Weakness(
        489, "Turn debug mode off in production.",
        rules=("sec-danger-007", "hipaa-008", "owasp-014", "cis-002"),
    ),
    "cors": Weakness(
        942, "List the allowed origins instead of using a wildcard.",
        rules=("hipaa-011", "soc2-002", "owasp-001", "cis-011"), also_cwes=(346,),
    ),
    "insecure-cookie": Weakness(
        614, "Set the Secure, HttpOnly and SameSite flags.",
        rules=("hipaa-012",), also_cwes=(1004, 1275),
    ),
    "idor": Weakness(
        639, "Check that the signed-in user may access the requested record.",
        rules=("soc2-003", "owasp-000", "cis-010"),
    ),
    "missing-access-check": Weakness(
        862, "Add the access check that the neighbors have, on the route or where its router is registered. "
             "If everyone may use this, mark it as a false positive and say why.", also_cwes=(306,),
    ),
    "swallowed-exception": Weakness(
        390, "Handle the error, or at least log it.",
        rules=("soc2-004", "owasp-023", "cis-012"), also_cwes=(703,),
    ),
    "missing-audit-log": Weakness(
        778, "Log who did what and when.", rules=("soc2-005", "owasp-024", "cis-013"),
    ),
    "auth-bypass": Weakness(
        287, "Remove the bypass.", rules=("soc2-000", "soc2-001", "owasp-002", "cis-008", "cis-009"),
    ),
    "vulnerable-dependency": Weakness(
        1395, "Upgrade the package.",
    ),
    "infrastructure": Weakness(
        16, "Change the configuration so that this check passes.",
    ),
    # Applications that use an AI model. Those that end in an interpreter count as one problem with what a
    # general scanner says about the same line.
    "model-output-code": Weakness(
        1426, "Do not run what the model writes. Let it choose from a fixed list of actions, or run its code in a sandbox "
              "without network, files or keys.", merge_as="untrusted-code",
    ),
    "model-output-shell": Weakness(
        1426, "Do not let the model write commands. Let it choose from a fixed list, and pass its values as separate "
              "arguments that you checked.", merge_as="command-injection",
    ),
    "model-output-sql": Weakness(
        1426, "Write the query yourself, and pass values from the model as parameters. If the model has to write queries, "
              "use a database account that can only read what this user may see.", merge_as="sql-injection",
    ),
    "model-output-html": Weakness(
        1426, "Escape the reply before it goes into the page, or clean it with an HTML sanitizer.", merge_as="xss",
    ),
    "text-in-system-prompt": Weakness(
        1427, "Keep the system prompt fixed. Send text from others in a user message, marked as data, and do not rely on "
              "the prompt to keep the model from doing something.",
    ),
    "secret-in-prompt": Weakness(
        201, "Take the credential out of the prompt. Use it in your own code, where the model cannot see it, and replace "
             "it if it was sent before.",
    ),
    "tool-without-approval": Weakness(
        285, "Ask a person before the tool acts, and show the real action and its values. Limit the tool to what it needs. "
             "If the step is approved elsewhere, mark this as a false positive and say where.",
    ),
    "model-decides": Weakness(
        285, "Save the reply as a proposal, and let a person approve it before it takes effect. Record who approved it.",
    ),
    "unlimited-model-use": Weakness(
        770, "Set a limit on the length of the reply and on the number of rounds, and stop when it is reached.",
    ),
    "unpinned-model": Weakness(
        494, "Name the exact version with revision and a commit id.",
    ),
    "model-code-trusted": Weakness(
        829, "Use a model that does not need its own code. If there is none, read that code and fix its version with revision.",
    ),
    # Speed and structure. These map to no control.
    "query-in-loop": Weakness(
        1050, "Fetch all the rows with one query before the loop, for example by filtering on the list of IDs. "
              "In Django, use select_related, prefetch_related or in_bulk.", category=Category.PERFORMANCE,
    ),
    "request-in-loop": Weakness(
        1050, "Use an endpoint that takes many items at once, or send the requests in parallel with a limit.",
        category=Category.PERFORMANCE,
    ),
    "await-in-loop": Weakness(
        1050, "If the steps do not depend on each other, start them together with Promise.all, "
              "in groups when there can be many.", category=Category.PERFORMANCE,
    ),
    "blocking-async": Weakness(
        1322, "Use the async version of this call, or move it to a thread with asyncio.to_thread.",
        category=Category.PERFORMANCE,
    ),
    "repeated-copy": Weakness(
        407, "Add to one array or object instead of copying it on every step.", category=Category.PERFORMANCE,
    ),
    "repeated-render": Weakness(
        407, "Keep the value between renders with useMemo.", category=Category.PERFORMANCE,
    ),
    "complex-code": Weakness(
        1121, "Split this function into smaller ones that each do one thing, and cover it with tests first.",
        category=Category.REFACTORING,
    ),
    "import-cycle": Weakness(
        1047, "Move what the files share into a file that imports neither of them.", category=Category.ARCHITECTURE,
    ),
    "large-file": Weakness(
        1080, "Split this file by responsibility.", category=Category.ARCHITECTURE,
    ),
    "wrong-way-dependency": Weakness(
        1061, "Move what both parts need into a place that neither of them depends on.", category=Category.ARCHITECTURE,
    ),
    "part-circle": Weakness(
        1047, "Decide which part is the lower one, and remove its imports of the others.", category=Category.ARCHITECTURE,
    ),
    "hub-file": Weakness(
        1048, "Split this file by the groups of files that use it.", category=Category.ARCHITECTURE,
    ),
    "skipped-layer": Weakness(
        1057, "Move the query to where the other routes have theirs.", category=Category.ARCHITECTURE,
    ),
    "scattered-settings": Weakness(
        1076, "Read every setting in the settings file, and import it from there.", category=Category.ARCHITECTURE,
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
    "model-output-code": "AI replies run as code",
    "model-output-shell": "AI replies run as commands",
    "model-output-sql": "AI replies in database queries",
    "model-output-html": "AI replies in web pages without escaping",
    "text-in-system-prompt": "Outside text in the system prompt",
    "secret-in-prompt": "Secrets in prompts",
    "tool-without-approval": "AI tools that act without approval",
    "model-decides": "Records changed by an AI reply alone",
    "unlimited-model-use": "AI requests without a limit",
    "unpinned-model": "Models or datasets without a fixed version",
    "model-code-trusted": "Models that bring their own code",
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

# Classes about AI models that no CWE number of another scanner stands for.
_AI = {"model-output-code", "model-output-shell", "model-output-sql", "model-output-html", "text-in-system-prompt", "secret-in-prompt",
       "tool-without-approval", "model-decides", "unlimited-model-use", "unpinned-model", "model-code-trusted"}
_BY_CWE = {cwe: name for name, w in WEAKNESSES.items() if w.category == Category.SECURITY and name not in _AI
           for cwe in (w.cwe, *w.also_cwes)}
_BY_RULE = {rule: name for name, w in WEAKNESSES.items() for rule in w.rules}

HOLDS_SECRET = {"secret", "secret-in-prompt"}  # the line itself can be one


def weakness_of_rule(rule_id: str) -> str | None:
    return _BY_RULE.get(rule_id)


def from_cwe(cwe: int | None) -> str | None:
    return _BY_CWE.get(cwe) if cwe else None


def _unique(refs: Iterable[str | None]) -> list[str]:
    return list(dict.fromkeys(r for r in refs if r))


def classify(issue: Issue) -> Issue:
    """Add the class, CWE and compliance references that a Clarix rule leaves out."""
    name = issue.weakness or _BY_RULE.get(issue.rule_id or "")
    refs = [current_ref(r) for r in (issue.compliance_ref, issue.hipaa_reference, *issue.compliance_refs)]
    update: dict[str, object] = {
        "compliance_ref": refs[0],
        "compliance_refs": _unique([*refs, *general_refs(issue.model_copy(update={"weakness": name}))]),
    }
    if not name:
        return issue.model_copy(update=update)
    update |= {"weakness": name, "cwe": issue.cwe or f"CWE-{WEAKNESSES[name].cwe}"}
    if name in HOLDS_SECRET:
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
    # preferred, most of all when it knows that the value comes from an AI model,
    # and so is its severity. For a secret the highest counts, because
    # a rule that knows the format is surer than a scanner that goes by randomness.
    best = max(group, key=lambda i: (not i.source.endswith("_scanner"), i.weakness in _AI, SEVERITY_ORDER.index(i.severity.value)))
    judges = [i for i in group if not i.source.endswith("_scanner")] if best.weakness != "secret" else []
    return best.model_copy(update={
        "severity": max((i.severity for i in judges or group), key=lambda s: SEVERITY_ORDER.index(s.value)),
        "compliance_refs": _unique(ref for i in [best, *group] for ref in i.compliance_refs),
        "also_found_by": _unique(i.rule_id for i in group if i.rule_id != best.rule_id),
    })
