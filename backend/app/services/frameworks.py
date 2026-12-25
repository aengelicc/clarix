"""The compliance frameworks that findings are mapped to."""
from collections.abc import Sequence
from dataclasses import dataclass

from app.core.models import ComplianceChecklistItem, HipaaChecklistItem, Issue, ProjectReport


@dataclass(frozen=True)
class Framework:
    name: str
    prefix: str  # what its references start with
    disclaimer: str

    def refs(self, issue: Issue) -> list[str]:
        refs = issue.compliance_refs or [r for r in (issue.compliance_ref, issue.hipaa_reference) if r]
        return [r for r in refs if r.startswith(self.prefix)]


FRAMEWORKS = {
    "hipaa": Framework("HIPAA Security Rule", "§164",
                       "It does not replace the risk analysis that the Security Rule requires."),
    "pci": Framework("PCI-DSS v4.0", "PCI-DSS", "Certification requires an assessment under the PCI-DSS program."),
    "gdpr": Framework("GDPR", "GDPR", "It covers technical measures only and is not legal advice."),
    "soc2": Framework("SOC 2", "SOC 2", "A SOC 2 report can only be issued by a licensed CPA firm."),
    "owasp": Framework("OWASP Top 10 (2021)", "A", "It does not replace a penetration test."),
    "cis": Framework("CIS Controls v8", "CIS v8", "It covers only the controls that show in code and configuration."),
}


def get_framework(key: str | None) -> Framework | None:
    if not key:
        return None
    if key.lower() not in FRAMEWORKS:
        raise ValueError(f"Unknown framework: {key}. Choose from: {', '.join(FRAMEWORKS)}.")
    return FRAMEWORKS[key.lower()]


def checklist(report: ProjectReport, key: str) -> Sequence[HipaaChecklistItem | ComplianceChecklistItem]:
    return getattr(report, f"{key}_checklist")
