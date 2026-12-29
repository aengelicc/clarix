"""The report on one scan as a file: HTML for an auditor, or PDF and Word that start with a page for people who decide."""
from typing import Literal, get_args

from app.core.models import ProjectReport
from app.services.audit_report import build_audit_report
from app.services.compare import Comparison
from app.services.lifetime import ProjectState
from app.services.load_test import LoadTestResult
from app.services.report_content import Detail, build_document

ReportFormat = Literal["html", "pdf", "docx"]
FORMATS: tuple[ReportFormat, ...] = get_args(ReportFormat)
MEDIA_TYPES: dict[str, str] = {
    "html": "text/html; charset=utf-8", "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}


def write_report(format_: ReportFormat, report: ProjectReport, comparison: Comparison | None = None, framework: str | None = None,
                 detail: Detail = "serious", report_sha256: str = "", load_test: LoadTestResult | None = None,
                 project: ProjectState | None = None) -> bytes:
    """`project` is for PDF and Word. Raises ValueError when the file cannot be made, with the reason."""
    if format_ == "html":
        return build_audit_report(report, comparison, framework, report_sha256, load_test).encode("utf-8", errors="replace")
    try:
        # Not everybody needs these packages, so only a report loads them.
        if format_ == "pdf":
            from app.services.report_pdf import write_pdf as write
        else:
            from app.services.report_word import write_word as write
    except ImportError:
        raise ValueError("PDF and Word reports need more packages. Install them with: pip install python-docx reportlab pillow") from None
    return write(build_document(report, comparison, framework, detail, report_sha256, load_test, project))
