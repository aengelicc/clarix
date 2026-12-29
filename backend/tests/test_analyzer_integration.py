"""The analyzer fills in the checklists from a real scan."""
import tempfile
from pathlib import Path


def test_analyzer_populates_owasp_and_cis_checklists():
    """Run the analyzer on a tiny repo with one OWASP and one CIS hit; check both checklists are non-empty."""
    from app.services.analyzer import CodeAnalyzer

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        # File with a deliberately vulnerable pickle.load (OWASP A08 / CIS 16.10).
        vuln = tmp_path / "app.py"
        vuln.write_text("import pickle\ndata = pickle.loads(request.body)\n", encoding="utf-8")

        files = [(vuln, "app.py", vuln.stat().st_size)]
        analyzer = CodeAnalyzer(llm_client=None)
        report = analyzer.analyze_repo(
            repo_path=str(tmp_path),
            files=files,
            repo_name="sample",
            source_type="local",
            mode="static",
        )

        for framework in ("owasp-2025", "cis-8.1"):
            [checklist] = [c for c in report.checklists if c.framework == framework]
            assert any(i.status == "fail" for i in checklist.items), framework
        # The actual file analysis should have at least one issue.
        assert any(len(fa.issues) > 0 for fa in report.file_analyses)
