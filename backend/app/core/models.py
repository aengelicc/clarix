"""Pydantic models for Clarix API."""
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, computed_field, model_validator

from app.core.areas import Area, area


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Canonical severity ordering from least to most severe — single source of truth.
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


class Category(str, Enum):
    BUG = "bug"
    SECURITY = "security"
    PERFORMANCE = "performance"
    REFACTORING = "refactoring"
    DEPLOYMENT = "deployment"
    ARCHITECTURE = "architecture"


class Place(BaseModel):
    file: str
    line: int | None = None


class SecondLook(BaseModel):
    """What the AI said when it was asked about one finding again. It never hides a finding or changes its severity."""
    verdict: Literal["confirmed", "disputed", "unsure"]
    reason: str = ""
    proof: Place | None = None  # the line that shows it


class Design(BaseModel):
    """What a finding about the structure of an application says besides its description. See app/services/design.py."""
    title: str
    why: str = ""  # what it leads to
    effort: Literal["small", "medium", "large"] | None = None
    steps: list[str] = Field(default_factory=list)  # each one leaves the application working
    present: str = ""  # the structure in one line, from the AI
    proposed: str = ""
    intended: str = ""  # a sentence in the code that explains it, so that it is probably meant this way
    intended_in: str = ""  # the file with that sentence


class Issue(BaseModel):
    category: Category
    severity: Severity
    file: str
    line: int | None = None
    description: str
    recommendation: str
    code_snippet: str | None = None
    source: str = "llm"
    rule_id: str | None = None  # set by static scanners from rules.json; None for LLM-detected issues
    hipaa_reference: str | None = None
    compliance_ref: str | None = None
    compliance_refs: list[str] = Field(default_factory=list)  # every control this finding concerns
    weakness: str | None = None  # class from app/services/weaknesses.py
    cwe: str | None = None
    also_found_by: list[str] = Field(default_factory=list)  # rules that reported the same problem
    line_hash: str | None = None  # fingerprint of the line's text, to recognise it after it moves
    other_places: list[Place] = Field(default_factory=list)  # that the problem is also about, such as the path that does it right
    second_look: SecondLook | None = None
    design: Design | None = None  # only on findings about architecture

    @computed_field  # type: ignore[prop-decorator]
    @property
    def area(self) -> Area:
        return area(self.file)


# What a checklist entry can say. None of these means "compliant": a scan can
# show a problem, but cannot prove that a control is met.
#   fail         at least one finding
#   no_findings  every mapped rule ran on every source file and found nothing
#   incomplete   nothing found, but some rules were off or some files unchecked
#   not_checked  no enabled rule maps to this control, or no file was scanned
ChecklistStatus = Literal["fail", "no_findings", "incomplete", "not_checked"]


class ComplianceChecklistItem(BaseModel):
    framework: str = ""
    section: str
    title: str
    description: str
    findings_count: int = 0
    status: str = "not_checked"  # see ChecklistStatus
    worst_severity: str | None = None
    reason: str = ""  # why it was not checked


class Checklist(BaseModel):
    """The controls of one edition of a framework. See app/services/frameworks.py."""
    framework: str  # its id with the edition, such as "owasp-2025"
    name: str
    label: str = ""
    disclaimer: str = ""
    upcoming: str = ""  # an edition that was announced but not in force at the time of the scan
    items: list[ComplianceChecklistItem] = Field(default_factory=list)


# The editions of reports from before checklists had one, with the names used then.
_FIRST_EDITIONS = {
    "hipaa": ("hipaa-2013", "HIPAA Security Rule"), "pci": ("pci-4.0", "PCI-DSS v4.0"), "gdpr": ("gdpr-2016", "GDPR"),
    "soc2": ("soc2-2017", "SOC 2"), "owasp": ("owasp-2021", "OWASP Top 10 (2021)"), "cis": ("cis-8", "CIS Controls v8"),
}


class FileAnalysis(BaseModel):
    file_path: str
    language: str
    size_bytes: int
    sha256: str | None = None  # of the text that was scanned
    issues: list[Issue] = Field(default_factory=list)
    summary: str = ""
    token_count: int = 0
    analyzed: bool = True  # static rules ran on this file
    ai_status: Literal["not_requested", "reviewed", "failed", "not_reviewed"] = "not_requested"
    skip_reason: str | None = None


class UncheckedFile(BaseModel):
    path: str
    reason: str


class AIStep(BaseModel):
    """One part of the AI review across files. See app/services/topic_review.py."""
    id: str
    name: str
    wanted: int = 0  # pieces of code, or findings
    done: int = 0
    failed: bool = False  # asking again can help
    problem: str = ""


class OldFindingAnswer(BaseModel):
    """What the AI said when it was asked whether a problem from an earlier scan is still there. It is evidence, not a decision."""
    file: str
    category: Category
    description: str
    answer: Literal["present", "gone", "unsure"]
    reason: str = ""
    line: int | None = None
    same_as: str = ""  # the description of a finding of this scan, in the same file, that is the same problem


class AIModelUsage(BaseModel):
    """What one model of a scan used."""
    model: str
    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None  # None when Clarix does not know the price of the model


class AICoverage(BaseModel):
    requested: bool = False
    files_wanted: int = 0  # that this review is about
    left_out: dict[str, int] = Field(default_factory=dict)  # by design, by kind: tests, docs, data
    files_reviewed: int = 0
    files_failed: list[UncheckedFile] = Field(default_factory=list)
    files_not_reviewed: list[UncheckedFile] = Field(default_factory=list)
    findings_dropped: int = 0  # malformed, or naming a file that was not sent
    architecture_status: Literal["not_run", "completed", "failed"] = "not_run"
    architecture_error: str = ""
    architecture_files: int = 0
    steps: list[AIStep] = Field(default_factory=list)
    old_findings: list[OldFindingAnswer] = Field(default_factory=list)
    # Used by this run. Replies read back from an earlier run are free and not counted.
    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float | None = None  # None when Clarix does not know the price of a model
    models: list[AIModelUsage] = Field(default_factory=list)  # the same, for each model


class ScannerRun(BaseModel):
    """How one external scanner did. See app/services/external_scanners.py."""
    id: str
    name: str
    status: Literal["completed", "partial", "failed", "missing", "not_applicable"]
    detail: str = ""
    findings: int = 0  # before duplicates are merged
    version: str = ""
    unread_files: list[str] = Field(default_factory=list)  # could not be parsed
    unread_reasons: dict[str, str] = Field(default_factory=dict)  # file to what is wrong with it, when known


class SuppressedFinding(BaseModel):
    """A finding hidden by a false-positive mark, with the reason that was given."""
    issue: Issue
    reason: str = ""
    marked_by: str = ""
    marked_at: str = ""


class ScanCoverage(BaseModel):
    """What the scan checked and what it did not."""
    files_found: int = 0
    files_scanned: int = 0
    files_not_scanned: list[UncheckedFile] = Field(default_factory=list)
    files_partly_scanned: list[UncheckedFile] = Field(default_factory=list)
    files_unread: list[UncheckedFile] = Field(default_factory=list)  # by a scanner, mostly for syntax errors
    source_left_out: list[UncheckedFile] = Field(default_factory=list)  # folders and file types, not single files
    excluded_directories: list[str] = Field(default_factory=list)
    hidden_files: int = 0
    gitignored_files: int = 0
    unsupported_files: int = 0
    rules_enabled: int = 0
    rules_total: int = 0
    rules_run: dict[str, str] = Field(default_factory=dict)  # rule id to a fingerprint of its definition
    findings_suppressed: int = 0
    suppressed: list[SuppressedFinding] = Field(default_factory=list)
    # What became of files that had findings in an earlier scan of the same code.
    earlier_files: dict[str, Literal["present", "left_out", "gone"]] = Field(default_factory=dict)
    scanners: list[ScannerRun] = Field(default_factory=list)
    ai: AICoverage = Field(default_factory=AICoverage)
    complete: bool = False
    notes: list[str] = Field(default_factory=list)  # the gaps above, in words


class CodeFolder(BaseModel):
    name: str
    files: int
    lines: int
    uses: dict[str, int] = Field(default_factory=dict)  # other folder to how many imports of it


class CodeFile(BaseModel):
    file: str
    used_by: int
    uses: int


class CodeMap(BaseModel):
    """How the Python and JavaScript/TypeScript files depend on each other. See app/services/codemap.py."""
    files: int
    lines: int
    links: int  # imports between files of the project
    circles: int
    folders: list[CodeFolder] = Field(default_factory=list)
    most_used: list[CodeFile] = Field(default_factory=list)


class DesignReview(BaseModel):
    """What the checks of the structure covered. See app/services/architecture.py."""
    files: int  # of the application, without tests, scripts and migrations
    judged: bool  # False when the application is too small for advice about its structure
    links: int  # imports that could be followed
    missed: int = 0  # imports of the project's own code that could not
    left_out: int = 0  # findings beyond the most important ones of each kind
    verdict: str = ""  # of the AI, in plain words
    fits: Literal["yes", "partly", "no", ""] = ""  # whether the design makes sense for the application

    @computed_field  # type: ignore[prop-decorator]
    @property
    def incomplete(self) -> bool:
        """So many imports were missed that "no findings" says little."""
        return self.missed >= 10 and self.missed > (self.links + self.missed) / 5


class RouteCheck(BaseModel):
    name: str
    where: Literal["route", "router", "registration", "app", "function"]
    sure: bool = True  # False when the code does not show that it applies, or that it turns anyone away


class WebRoute(BaseModel):
    """One address of a web application. See app/services/routes.py."""
    framework: str
    method: str  # "*" for any
    path: str
    file: str
    line: int
    handler: str = ""
    status: Literal["guarded", "open", "unknown"]
    public: bool = False  # meant for everyone, going by its name or by what the code says
    checks: list[RouteCheck] = Field(default_factory=list)


class LanguageBreakdown(BaseModel):
    language: str
    file_count: int
    line_count: int


class ProjectReport(BaseModel):
    repo_name: str
    source_type: str
    languages: list[LanguageBreakdown] = Field(default_factory=list)
    overall_risk_score: int = Field(0, ge=0, le=100)
    overall_assessment: str = ""
    file_analyses: list[FileAnalysis] = Field(default_factory=list)
    project_level_issues: list[Issue] = Field(default_factory=list)
    security_findings: list[Issue] = Field(default_factory=list)
    checklists: list[Checklist] = Field(default_factory=list)
    ai_libraries: list[str] = Field(default_factory=list)  # that the application uses, see app/services/ai_app_checks.py
    coverage: ScanCoverage | None = None
    code_map: CodeMap | None = None
    design_review: DesignReview | None = None
    routes: list[WebRoute] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    generated_at: str = ""

    @model_validator(mode="before")
    @classmethod
    def _read_older_report(cls, data: Any) -> Any:
        """Reports used to have one field for each of six frameworks, without an edition."""
        if not isinstance(data, dict) or "checklists" in data:
            return data
        old = [{"framework": id_, "name": name, "items": items} for key, (id_, name) in _FIRST_EDITIONS.items()
               if (items := data.get(f"{key}_checklist"))]
        return {**data, "checklists": old} if old else data


class SecurityRule(BaseModel):
    id: str
    name: str
    pattern: str
    severity: Severity
    description: str
    recommendation: str
    language: str = "*"        # "*" = any; e.g. "Python", "JavaScript"
    scanner: str               # "security", or a framework such as "hipaa"
    rule_type: str             # "secret", "dangerous", "compliance"
    compliance_ref: str | None = None
    enabled: bool = True
    builtin: bool = True


class SecurityRuleCreate(BaseModel):
    name: str
    pattern: str
    severity: Severity
    description: str
    recommendation: str
    language: str = "*"
    scanner: str = "security"
    rule_type: str = "dangerous"
    compliance_ref: str | None = None


class SecurityRuleUpdate(BaseModel):
    name: str | None = None
    pattern: str | None = None
    severity: Severity | None = None
    description: str | None = None
    recommendation: str | None = None
    language: str | None = None
    compliance_ref: str | None = None
    enabled: bool | None = None


class AnalyzeRequest(BaseModel):
    source: str
    source_type: str = "github"  # github or local
    github_pat: str | None = None
    llm_provider: str | None = None  # "openai" or "anthropic"
    api_key: str | None = None       # overrides server-side env var for this request
    # These override the server's models. `llm_model` alone is used for everything.
    llm_model: str | None = None
    llm_deep_model: str | None = None  # for what needs more than one file, and the second look
    # Stop sending files to the AI once this scan has cost this much, in US dollars.
    max_cost_usd: float | None = Field(None, gt=0)
    # "app" leaves tests, documentation and data files out of the AI review.
    ai_scope: Literal["app", "all"] = "app"
    # Limits on AI review only. Static rules run on every source file.
    max_files: int | None = Field(None, ge=1)
    max_file_size_kb: int | None = Field(None, ge=1)
    static_only: bool = False  # deprecated — use analysis_mode="static"
    analysis_mode: Literal["static", "per_file", "bundle"] = "per_file"
    # Optional list of compliance frameworks to focus the LLM on. Examples:
    # ["hipaa"], ["pci", "soc2"], ["gdpr"]. Omit (or pass []) to use the
    # generic prompt. GET /api/frameworks lists them.
    frameworks: list[str] | None = None
    label: str | None = Field(None, max_length=100)  # such as a release number, for the history of the project


class ResumeRequest(BaseModel):
    github_pat: str | None = None
    api_key: str | None = None


class ConfirmedRequest(ResumeRequest):
    """A scan with AI costs money, so running it again needs `confirm_cost`."""
    confirm_cost: bool = False
    # Leave it out to keep the limit of the earlier scan. null means no limit.
    max_cost_usd: float | None = Field(None, gt=0)


class RescanRequest(ConfirmedRequest):
    without_ai: bool = False  # free, so it needs no `confirm_cost`


class AIReviewRequest(ResumeRequest):
    """Review the application code that has no AI review yet."""
    llm_provider: Literal["anthropic", "openai"]
    llm_model: str | None = None
    llm_deep_model: str | None = None
    max_cost_usd: float | None = Field(None, gt=0)


class PlanRequest(BaseModel):
    framework: str | None = None
    llm_provider: str | None = None
    api_key: str | None = None


class ScanSummary(BaseModel):
    id: str
    created_at: str
    updated_at: str
    # "interrupted" means that the server stopped while the scan was running.
    status: Literal["queued", "running", "completed", "failed", "cancelled", "interrupted"]
    source: str
    source_type: str  # "github", "local" or "imported"
    project_id: str
    label: str | None = None
    repo_name: str | None = None
    analysis_mode: str
    llm_provider: str
    error: str | None = None
    has_report: bool = False
    ai_unfinished: bool = False  # some AI calls failed, so resuming can add to the report
    # Progress, only while the scan is queued or running.
    message: str = ""
    current: int = 0
    total: int = 0


class AnalyzeResponse(BaseModel):
    success: bool
    report: ProjectReport | None = None
    error: str | None = None
