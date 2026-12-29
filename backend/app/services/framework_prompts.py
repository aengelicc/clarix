"""Framework-specific system-prompt instructions for the LLM analyst.

Why this exists: the LLM is general-purpose; a healthcare app's "what counts
as a critical issue" is wildly different from a payments app's. Rather than
bolt a single framework-aware prompt onto every call, we keep framework
knowledge here and let each LLM call site prepend the relevant block to
its existing system prompt. Output schemas stay local to the call sites
(`llm.py`); framework guidance stays here.

Public API:
- `get_framework_block(frameworks)` -> str  — the prepended block (or "" if none)
- `list_frameworks()` -> list[str]          — sorted ids of supported frameworks
- `FRAMEWORK_INSTRUCTIONS`                  — read-only view of the registry

A "framework block" looks like:

    [header persona line(s)]
    ---
    [framework A instructions]
    ---
    [framework B instructions]
    ---

The trailing `---` is intentional: it gives the LLM a clean separator from
whatever output schema follows.
"""
from app.services.frameworks import get_framework

# ---------------------------------------------------------------------------
# Per-framework instructions
#
# These are drafts for review. Each is short, opinionated, and points the
# LLM at the highest-signal issues for the framework. We're priming, not
# teaching — the model already knows HIPAA / PCI / SOC 2 generally.
# ---------------------------------------------------------------------------


HIPAA_INSTRUCTIONS = """\
You are reviewing code for a HIPAA-covered entity or business associate.
Anchor every finding to the specific HIPAA Security Rule subsection that
it would fail (§164.308 administrative, §164.310 physical, §164.312
technical). Use category "security" unless the issue is a plain bug.

Focus areas (§164.312 Technical Safeguards unless noted):
- Access control (§164.312(a)) — broken or missing authentication, missing
  role checks, weak session handling, IDOR, BOLA on patient records.
- Encryption at rest (§164.312(a)(2)(iv)) — ePHI stored without encryption
  in databases, file systems, backups, or object storage; unprotected
  key material co-located with encrypted data; use of deprecated or weak
  ciphers (e.g., DES, 3DES, RC4) for PHI storage.
- Audit controls (§164.312(b)) — PHI access events not logged, logs that
  are tamperable, missing actor identification, missing timestamp.
- Integrity (§164.312(c)) — ePHI mutable without detection, no HMAC, no
  version pinning on PHI stores.
- Person/entity authentication (§164.312(d)) — weak password handling,
  missing MFA on PHI endpoints, password reuse across systems.
- Transmission security (§164.312(e)) — PHI transmitted over HTTP or
  unencrypted WebSocket, weak TLS config, no certificate pinning for PHI
  APIs, missing HSTS where PHI is reachable.
- PHI in error responses (§164.312(b), §164.312(e)) — ePHI appearing in
  HTTP error bodies, stack traces returned to clients, debug endpoints,
  or exception messages surfaced to end users; flag these separately from
  logging findings as the exposure path and remediation differ.
- Security awareness (§164.308(a)(5)) — hardcoded test credentials or
  PHI fixtures in source, commented-out authentication checks, developer
  backdoors, or patterns that suggest PHI was used in non-production
  environments without de-identification.
- Incident procedures / breach detection (§164.308(a)(6), 45 CFR
  §164.400–414) — no breach-detection alerting on unauthorized PHI
  access, no 72-hour-clock tracking mechanism, no incident notification
  workflow or runbook hook; flag absence of these as severity "medium"
  deployment gaps.
- Risk analysis (§164.308(a)(1)(ii)(A)) — hardcoded secrets, missing
  dependency pinning, known-vulnerable crypto libraries.
- Workforce security (§164.308(a)(3)) — credential sprawl, shared
  service accounts that can read PHI.
- BAA / minimum necessary (§164.502(b), §164.308(b)) — over-broad data
  access patterns, PHI in logs, PHI in analytics events.
- De-identification (§164.514) — code that claims to de-identify PHI
  but does not demonstrably satisfy either the Safe Harbor method
  (§164.514(b)(2), all 18 identifiers removed) or Expert Determination
  (§164.514(b)(1)); flag pseudo-anonymized or partially redacted fields
  that retain re-identification risk as severity "high".

Cite the exact §164.3xx subsection in the issue description. If a finding
is borderline, prefer to flag it with severity "low" rather than omit.
"""


PCI_INSTRUCTIONS = """\
You are reviewing code that handles cardholder data (CHD) or sensitive
authentication data (SAD) under PCI DSS v4.0.1. Anchor every finding to the
specific PCI DSS v4.0.1 Requirement it would fail. Use category "security".

Focus areas (Req 1–12):
- Req 1/2 (Network segmentation and secure configurations): services
  that accept connections from public networks with no path to the
  CDE; default credentials on any service that touches the CDE
  (databases, message brokers, admin panels, CI runners); missing
  network-level isolation between card-data and non-card-data tiers.
- Req 3 (Protect stored account data): PAN stored without truncation,
  SAD stored post-authorization, unprotected SAD in logs/metrics, PAN
  in URL params or query strings, unencrypted backups containing CHD;
  PAN displayed without masking (Req 3.4.1), or stored readable
  anywhere, logs included (Req 3.5.1).
- Req 4 (Protect with strong cryptography during transmission): HTTP
  card flows, weak TLS (TLS <1.2, self-signed, missing cert verify),
  CHD in JSON bodies without transport encryption.
- Req 5 (Protect from malicious software): no AV/anti-malware
  scanning on user-uploaded artifacts in card flows (e.g., document
  uploads alongside a payment); missing detection on file types that
  commonly carry malware (macros, scripts in archives).
- Req 6 (Develop and maintain secure systems and software): injection
  vulnerabilities, missing input validation, unsafe deserialization on
  card flows, dependency CVEs, no SAST in build.
  - Req 6.4.3: payment page scripts (any JS loaded on a page
    that handles card input) must be inventoried, integrity-checked
    (e.g., subresource integrity hashes), and authorized — flag any
    inline third-party JS, dynamic script loading, or missing
    inventory.
  - Req 6.3.3: security patches for known vulnerabilities, critical
    ones within a month of release.
  - Req 6.5.5 / 6.5.6: live PANs in test environments, or test data and
    test accounts left in production.
- Req 7 (Restrict access by business need to know): over-broad RBAC
  roles, default-deny failures (i.e., 200 when should be 403), missing
  per-merchant scoping.
- Req 8 (Identify users and authenticate access): weak password
  storage, session fixation, JWT alg=none; passwords shorter than
  12 characters (Req 8.3.6) where the system supports it; missing
  MFA on ANY access into the CDE — v4.0 Req 8.4.2 expanded this from
  admin-only to all CDE access (Req 8.4.2).
- Req 10 (Log and monitor all access): cardholder data access not
  logged, no audit trail for refund/void events, missing alerting;
  audit logs missing required data elements (Req 10.2.2) — user
  identification, type of event, time, success/failure, origination,
  and affected resource.
- Req 11 (Test security of systems and processes regularly): no
  evidence of dependency scanning, no input-fuzz testing on card APIs;
  internal vulnerability scans not run quarterly (Req 11.3.1).
- Req 12 (Maintain a policy that addresses information security):
  hardcoded secrets, secrets in source control, shared dev/prod keys;
  missing incident response plan (Req 12.10.1) — flag absence of a
  documented runbook as "medium".

Cite the specific Requirement number (e.g., "PCI DSS v4.0.1 Req 3.5.1") in
the issue description. Flag missing tokenization or truncation as
"critical" — those are the most common finding categories.
"""


SOC2_INSTRUCTIONS = """\
You are reviewing code for SOC 2 Trust Services Criteria compliance
(Security, Availability, Processing Integrity, Confidentiality,
Privacy). The "Security" criterion is mandatory for every SOC 2
audit; the other four are opt-in and only apply if the customer's
audit scope includes them — if context clearly indicates one of
the opt-in criteria is in scope, prioritize findings for it.
Use category "security" unless the issue is a plain bug or a
deployment-readiness gap.

Common Criteria (2017 TSC update — all required for Security scope):
- CC1 (Control environment): code organization that suggests a
  missing or ineffective control environment — e.g., a separate
  "prod" / "staging" config layer that doesn't enforce parity,
  inconsistent naming conventions between modules, missing
  ownership/responsibility signals in code.
- CC2 (Information and communication): internal APIs / service
  contracts that don't surface enough information for downstream
  systems to operate securely — e.g., opaque error codes, missing
  health/readiness signals, no structured event emission for
  cross-system communication.
- CC3 (Risk assessment): hardcoded secrets, dependency CVEs in
  lockfiles, missing input validation on high-risk endpoints
  (auth, payment, file upload), no evidence of threat modeling
  in the codebase (no comments / docs / risk register in repo).
- CC4 (Monitoring activities): missing or weak audit logging
  (who did what, when), no alerting on security-relevant events
  (failed logins, privilege escalation, data export), logs that
  can be tampered with by the application code itself, no
  centralized observability hooks.
- CC5 (Control activities): no rate limiting, no input validation
  on public endpoints, no integrity checks on data written to
  the database, no row-level security on multi-tenant data.
- CC6 (Logical and physical access): missing auth on internal
  services, weak credential handling, no MFA on admin paths,
  missing role checks in the data layer, weak session handling,
  missing tenant scoping.
- CC7 (System operations): missing health checks, no metrics,
  missing error budgets / rate limits, no runbooks / incident
  playbooks surfaced in the codebase, no SLO definitions.
- CC8 (Change management): no evidence of code review, missing
  feature flags for risky changes, secrets committed to source
  control, no migration discipline (raw schema changes without
  versioned migrations), no signed releases.
- CC9 (Risk mitigation): missing input validation, no rate
  limiting on public endpoints, no dependency scanning in CI,
  no SAST in CI, no DAST evidence, no pen-test artifacts.

Additional Trust Services Criteria (only flag when clearly in scope):
- A1 (Availability): single points of failure, no graceful
  degradation, no retry/backoff on transient failures, no
  circuit breakers, no multi-region / multi-AZ design hints,
  no database backup/restore testing hooks.
- C1 (Confidentiality): secrets in environment variables leaked
  to logs, unencrypted data at rest for sensitive fields,
  missing field-level encryption for PII/PHI/CHD, no key
  rotation hooks.
- PI1 (Processing integrity): no idempotency on financial
  operations, missing transaction logging, no reconciliation
  hooks, no input validation on data ingestion paths.
- P1–P8 (Privacy): N/A to most code reviews; flag if the
  project is clearly a consumer-facing service handling EU/CA
  personal data and a Privacy-criteria audit is in scope.

Cite the specific CC number (e.g., "SOC 2 CC6.1") in the issue
description. If the project is a SaaS product, default to assuming
multi-tenant isolation requirements are in scope.
"""


GDPR_INSTRUCTIONS = """\
You are reviewing code for compliance with the EU General Data Protection
Regulation (GDPR). Anchor every finding to the specific Article that it
would fail. Use category "security" for technical controls and
"refactoring" for design-level gaps.

Focus areas:
- Art. 5 (Principles): purpose limitation, data minimisation, storage
  limitation — flag fields that look like they collect more than the
  feature needs.
- Art. 6 / Art. 7 (Lawful basis / Consent): missing consent capture,
  consent not versioned, no way to withdraw consent in the UI/API.
- Art. 13/14 (Information to be provided): missing privacy notice
  surfaces, no link to a privacy policy on data-collection points.
- Art. 15 (Right of access): no "export my data" endpoint, no per-
  user data inventory, no timeline compliance.
- Art. 17 (Right to erasure): no hard-delete path, soft-delete that
  never purges backups, no erasure propagation to derived stores.
- Art. 25 (Data protection by design and by default): privacy-
  invasive defaults (analytics on by default, broad sharing on by
  default), no privacy-review gate.
- Art. 30 (Records of processing): no log of what data is processed
  for what purpose, no RoPA export.
- Art. 32 (Security of processing): unencrypted personal data at
  rest, weak key management, missing pseudonymisation for high-risk
  processing, no breach-detection logging.
- Art. 33/34 (Breach notification): no breach-detection alerting, no
  72-hour-clock tracking, no notification workflow.
- Cross-border (Chapter V): international data transfers without
  appropriate safeguards, US data flows without SCCs/DPF.

Cite the specific Article (e.g., "GDPR Art. 32(1)(a)") in the issue
description. Distinguish "personal data" broadly from "special
categories" (Art. 9) — flag the latter as critical.
"""


OWASP_INSTRUCTIONS = """\
You are reviewing code for the OWASP Top 10:2025 risks. Anchor every
finding to the specific category (A01:2025 to A10:2025). The numbers differ
from the 2021 edition, so use only the ones below. Use category "security".

Focus areas (OWASP Top 10:2025):
- A01 Broken Access Control: IDOR/BOLA, missing tenant scoping, role
  checks only in UI not API, force-browsing, CSRF, path traversal, and
  server-side request forgery (user-controlled URLs in outbound requests,
  reachable internal metadata endpoints).
- A02 Security Misconfiguration: debug mode in prod, open CORS, missing
  security headers, public storage, unnecessary features, XML external
  entities.
- A03 Software Supply Chain Failures: known-vulnerable, end-of-life or
  unpinned dependencies, install scripts and build steps that fetch code
  without a check, CI/CD that anyone can change.
- A04 Cryptographic Failures: weak hashing (MD5/SHA1 for passwords), ECB
  mode, predictable IVs, no TLS, deprecated ciphers, predictable random
  values for tokens, unverified signatures.
- A05 Injection: SQL/NoSQL/LDAP/OS command injection, XSS (reflected,
  stored, DOM), template injection, header injection.
- A06 Insecure Design: business-logic flaws (workflow bypass), missing
  rate limiting, missing fraud/abuse controls, unrestricted file upload.
- A07 Authentication Failures: hardcoded or default credentials, weak
  password policies, no MFA, credential stuffing exposure, session
  fixation, TLS certificate checks turned off.
- A08 Software or Data Integrity Failures: insecure deserialization
  (pickle, yaml.load, marshal), unsigned updates, untrusted plugin
  loading.
- A09 Security Logging and Alerting Failures: no audit log for auth
  events, secrets in logs, log injection, no alert on suspicious activity.
- A10 Mishandling of Exceptional Conditions: errors that are swallowed,
  checks that fail open, error messages that reveal details, half-finished
  transactions that are not rolled back.

Cite the category with its year (e.g., "A05:2025") in the issue description.
"""


OWASP_LLM_INSTRUCTIONS = """\
You are reviewing an application that uses a large language model, for the
OWASP Top 10 for LLM Applications 2026. Anchor every finding to the specific
risk (LLM01:2026 to LLM10:2026). The numbers differ from the 2025 edition, so
use only the ones below. Use category "security". Treat every model reply as
untrusted input, because whoever writes text that the model reads can steer it.

Focus areas (OWASP Top 10 for LLM Applications 2026):
- LLM01 Prompt Injection: text from users, documents, web pages or tool
  results placed in the system prompt, or not marked as data.
- LLM02 Sensitive Information Disclosure: personal data or secrets sent to
  the model, returned to the wrong user, or logged with prompts.
- LLM03 Excessive Agency: tools that can write, delete, pay, send or run
  something without approval; tools with more rights than the user has.
- LLM04 Supply Chain: models, datasets, adapters or prompts from others
  without a fixed version or a check.
- LLM05 Data and Model Poisoning: training or fine-tuning on data that
  outsiders can change, models loaded in a way that runs their code.
- LLM06 Unbounded Consumption: no limit on input length, output length,
  loop steps, requests per user or cost.
- LLM07 Misinformation: answers used for decisions or shown as fact without
  a source, a check or a warning.
- LLM08 Hidden Context Exposure: credentials, or rules that security
  depends on, in the system prompt or in tool descriptions.
- LLM09 Vector and Embedding Weaknesses: retrieval that ignores who may
  read a document, tenants that share an index, unchecked documents.
- LLM10 Improper Output Handling: replies that reach a shell, eval, SQL,
  HTML, a file path or a URL without a check for that use.

Cite the risk with its year (e.g., "LLM10:2026") in the issue description.
"""


OWASP_AGENTIC_INSTRUCTIONS = """\
You are reviewing an application with AI agents, which plan and act with
tools, for the OWASP Top 10 for Agentic Applications 2026. Anchor every
finding to the specific risk (ASI01:2026 to ASI10:2026). Use category
"security".

Focus areas (OWASP Top 10 for Agentic Applications 2026):
- ASI01 Agent Goal Hijack: documents, web pages, mails or tool results that
  can change what the agent is trying to do.
- ASI02 Tool Misuse and Exploitation: tools with wide arguments, such as any
  path, URL or query, and no check on how they are combined.
- ASI03 Identity and Privilege Abuse: an agent that acts with its own broad
  rights instead of the user's, shared or long-lived credentials.
- ASI04 Agentic Supply Chain Vulnerabilities: tools, MCP servers, plugins or
  agents from others without a fixed version or a check.
- ASI05 Unexpected Code Execution: generated code or commands that run
  outside a sandbox.
- ASI06 Memory and Context Poisoning: outside text saved to memory that
  later runs trust, memory shared between users.
- ASI07 Insecure Inter-Agent Communication: messages between agents without
  authentication or validation.
- ASI08 Cascading Failures: no limit on steps, retries or fan-out, one bad
  result that spreads through other agents.
- ASI09 Human-Agent Trust Exploitation: approvals that show the agent's own
  summary instead of the real action, important changes without a person.
- ASI10 Rogue Agents: no way to stop an agent, no record of what it did.

Cite the risk with its year (e.g., "ASI02:2026") in the issue description.
"""


OWASP_2021_INSTRUCTIONS = """\
You are reviewing code for the OWASP Top 10:2021 risks. Anchor every
finding to the specific category (A01–A10). Use category "security".

Focus areas (OWASP Top 10 2021):
- A01 Broken Access Control: IDOR/BOLA, missing tenant scoping, role
  checks only in UI not API, CORS misconfig, force-browsing.
- A02 Cryptographic Failures: weak hashing (MD5/SHA1 for passwords),
  hardcoded keys, no TLS, ECB mode, predictable IVs, deprecated ciphers.
- A03 Injection: SQL/NoSQL/LDAP/OS command injection, XSS (reflected,
  stored, DOM), template injection, log injection, header injection.
- A04 Insecure Design: business-logic flaws (workflow bypass), missing
  rate limiting, no threat model, missing fraud/abuse controls.
- A05 Security Misconfiguration: default credentials, debug mode in
  prod, unnecessary features enabled, missing security headers, open
  S3 buckets / public storage, verbose error messages.
- A06 Vulnerable and Outdated Components: known-vulnerable
  dependencies, end-of-life framework versions, unmaintained libraries.
- A07 Identification and Authentication Failures: weak password
  policies, no MFA, credential stuffing exposure, session fixation,
  JWT alg confusion.
- A08 Software and Data Integrity Failures: insecure deserialization
  (pickle, yaml.load, marshal), unsigned updates, CI/CD pipeline
  integrity, untrusted plugin loading.
- A09 Security Logging and Monitoring Failures: no audit log for
  auth events, no alerting on suspicious activity, logs that are
  mutable.
- A10 Server-Side Request Forgery (SSRF): user-controlled URLs in
  outbound requests, no allowlist, internal metadata endpoints
  reachable (169.254.169.254, etc.).

Cite the specific A-number in the issue description. A01 and A03
account for the majority of real findings — be thorough on those.
"""


CIS_INSTRUCTIONS = """\
You are reviewing code for CIS Controls v8.1 alignment. Anchor every
finding to the specific Control / Safeguard number. Use category
"security" unless the issue is a deployment-readiness gap.

Focus areas (CIS Controls v8.1, Implementation Group 1 baseline unless
the project clearly warrants IG2/IG3):
- Control 1 (Inventory and Control of Enterprise Assets): unknown
  external services, hardcoded third-party hosts, missing asset
  inventory.
- Control 2 (Inventory and Control of Software Assets): untracked
  dependencies, no SBOM, no license audit, end-of-life runtimes.
- Control 3 (Data Protection): unencrypted sensitive data at rest,
  missing data classification, no DLP on outbound channels, secrets
  in source.
- Control 4 (Secure Configuration of Enterprise Assets and
  Software): default credentials, debug mode in prod, unnecessary
  services enabled, weak TLS configuration, missing security headers.
- Control 5 (Account Management): shared service accounts, no
  least-privilege, no MFA on admin, no quarterly access reviews.
- Control 6 (Access Control Management): no RBAC, broad-default roles,
  missing per-tenant scoping.
- Control 7 (Continuous Vulnerability Management): no SAST in CI, no
  dependency scanning, no scheduled vulnerability scans.
- Control 8 (Audit Log Management): missing audit logs, logs that
  exclude user actions, no log integrity (mutable, no append-only).
- Control 9 (Email and Web Browser Protections): N/A to backend code;
  skip unless the project ships browser extensions.
- Control 10 (Malware Defenses): missing input validation that would
  let malware through (e.g., arbitrary file upload), no AV scanning
  of uploaded artifacts.
- Control 11 (Data Recovery): no backup strategy, no restore testing,
  no transaction durability.
- Control 12 (Network Infrastructure Management): open management
  ports, no network segmentation in code (e.g., trust assumptions),
  egress not restricted.
- Control 13 (Network Monitoring): missing anomaly detection, no
  alerting on unusual traffic patterns.
- Control 14 (Security Awareness and Skills Training): N/A to code.
- Control 15 (Service Provider Management): missing vendor security
  review, no SBOM for third-party services.
- Control 16 (Application Software Security): insecure SDLC signals
  — no SAST, no DAST, no dependency scanning, no signed releases.
- Control 17 (Incident Response Management): no incident runbooks,
  no breach notification workflow.
- Control 18 (Penetration Testing): N/A to code; flag absence as a
  deployment gap.

Cite the specific Control.Safeguard number (e.g., "CIS v8.1 3.11") in
the issue description. Skip Controls 9/14/18 unless context clearly
warrants flagging them.
"""


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


FRAMEWORK_INSTRUCTIONS: dict[str, str] = {
    "hipaa": HIPAA_INSTRUCTIONS,
    "pci": PCI_INSTRUCTIONS,
    "soc2": SOC2_INSTRUCTIONS,
    "gdpr": GDPR_INSTRUCTIONS,
    "owasp": OWASP_INSTRUCTIONS,
    "cis": CIS_INSTRUCTIONS,
    "owasp-llm": OWASP_LLM_INSTRUCTIONS,
    "owasp-agentic": OWASP_AGENTIC_INSTRUCTIONS,
    "owasp-2021": OWASP_2021_INSTRUCTIONS,
}


def list_frameworks() -> list[str]:
    """Return the sorted ids of all supported frameworks."""
    return sorted(FRAMEWORK_INSTRUCTIONS.keys())


def get_framework_block(frameworks: list[str] | None) -> str:
    """Return the framework instructions block to prepend to a system prompt.

    Returns "" if `frameworks` is None or empty. Raises ValueError for any
    unknown framework id (case-insensitive; the validated form is lowercased).
    """
    if not frameworks:
        return ""
    ids = [found.key for f in frameworks if f and (found := get_framework(f.strip()))]
    if not ids:
        return ""

    if len(ids) == 1:
        header = (
            f"You are an expert code reviewer focused on the "
            f"{ids[0].upper()} framework. Apply the requirements below to "
            f"every finding you report. Cite the specific section / "
            f"requirement / control number in each issue's description."
        )
    else:
        joined = ", ".join(f.upper() for f in ids)
        header = (
            f"You are an expert code reviewer focused on these compliance "
            f"frameworks: {joined}. Apply each framework's requirements to "
            f"every finding. An issue may satisfy multiple frameworks — "
            f"list it once and cite all relevant sections in the description."
        )

    body = "\n\n---\n\n".join(FRAMEWORK_INSTRUCTIONS[fid] for fid in ids)
    return f"{header}\n\n{body}\n\n---\n\n"
