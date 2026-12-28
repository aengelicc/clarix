"""Command-line interface for Clarix.

Subcommands:
- scan    Run static analysis on a local path. Output text/json/sarif.
- scanners  Show which external scanners are installed.
- plan    Turn a JSON report into a list of fix tasks, with AI steps if asked.
- compare Show what was fixed, what is left and what is new between two JSON reports.
- audit   Write an HTML report for an auditor from a JSON report.
- load    Measure how a running application copes with more and more users.
- rules   List all built-in rules (or filter by scanner).
- version Print the Clarix version and exit.

Exit codes:
  0  No findings at or above the severity threshold
  1  Findings at or above the severity threshold were found (compare: new findings)
  2  Usage / configuration error
  3  Internal error during scan
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from clarix_cli import __version__

# Exit codes — kept stable for CI consumers.
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_SCAN_ERROR = 3

# Severity ordering for threshold comparison.
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="clarix",
        description="Pre-deployment security analysis for your codebase.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- scan ---------------------------------------------------------------
    scan = sub.add_parser(
        "scan",
        help="Scan a local path and report findings.",
    )
    scan.add_argument("path", help="Path to a local directory to scan.")
    scan.add_argument(
        "--format", "-f",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    scan.add_argument(
        "--severity-threshold", "-t",
        choices=sorted(SEVERITY_RANK.keys()),
        default="low",
        help="Minimum severity to include in the output and to fail on. Default: low.",
    )
    scan.add_argument(
        "--fail-on",
        choices=sorted(SEVERITY_RANK.keys()),
        default=None,
        help="Severity at which the CLI should exit non-zero. Defaults to --severity-threshold.",
    )
    scan.add_argument(
        "--output", "-o",
        default=None,
        help="Write output to this file instead of stdout.",
    )
    scan.add_argument(
        "--max-files", type=int, default=None,
        help="Scan at most this many files (default: all). The rest are reported as not scanned.",
    )
    scan.add_argument(
        "--max-file-size-kb", type=int, default=None,
        help="Largest file to scan (default: MAX_STATIC_FILE_SIZE_KB). Larger ones are reported as not scanned.",
    )
    scan.add_argument(
        "--exclude", action="append", default=[], metavar="PATTERN",
        help="Leave out files matching this .gitignore-style pattern. Repeat for more. "
             "The report lists them as not scanned.",
    )
    scan.add_argument(
        "--scanners", default=None, metavar="LIST",
        help="External scanners to run: all, none, or a list such as bandit,gitleaks (default: SCANNERS, or all).",
    )
    scan.add_argument(
        "--include-hidden", action="store_true",
        help="Include hidden files and dotfile directories (default: only programs that git tracks).",
    )
    scan.add_argument(
        "--quiet", "-q", action="store_true",
        help="Suppress per-finding text output; useful with --format json/sarif.",
    )
    scan.add_argument(
        "--no-color", action="store_true",
        help="Disable ANSI colour in text output.",
    )

    scan.add_argument(
        "--baseline", default=None, metavar="REPORT",
        help="JSON report of an earlier scan. Shows what was fixed since, and records which files were deleted.",
    )

    # --- plan, compare, audit -----------------------------------------------
    frameworks = ("hipaa", "pci", "gdpr", "soc2", "owasp", "cis")
    plan = sub.add_parser("plan", help="Turn a JSON report into a list of fix tasks, worst first.")
    plan.add_argument("report", help="JSON report from `clarix scan --format json`.")
    plan.add_argument("--framework", choices=frameworks, default=None, help="Only findings for this framework.")
    plan.add_argument(
        "--ai", action="store_true",
        help="Ask the AI for specific steps. Sends the grouped findings, not whole files. "
             "Uses LLM_PROVIDER and its API key.",
    )
    plan.add_argument("--format", "-f", choices=("markdown", "json"), default="markdown")
    plan.add_argument("--output", "-o", default=None, help="Write to this file instead of stdout.")

    comparison = sub.add_parser("compare", help="Show what changed between two JSON reports of the same code.")
    comparison.add_argument("earlier", help="JSON report of the earlier scan.")
    comparison.add_argument("later", help="JSON report of the later scan.")
    comparison.add_argument("--format", "-f", choices=("text", "json"), default="text")
    comparison.add_argument("--output", "-o", default=None, help="Write to this file instead of stdout.")

    audit = sub.add_parser("audit", help="Write an HTML report for an auditor from a JSON report.")
    audit.add_argument("report", help="JSON report of the latest scan.")
    audit.add_argument("--load-test", default=None, metavar="RESULT", help="JSON result of `clarix load --format json`.")
    audit.add_argument("--baseline", default=None, metavar="REPORT", help="JSON report of an earlier scan.")
    audit.add_argument("--framework", choices=frameworks, default=None, help="Only this framework (default: all).")
    audit.add_argument("--output", "-o", default=None, help="Write to this file instead of stdout.")

    # --- rules --------------------------------------------------------------
    rules = sub.add_parser("rules", help="List built-in rules.")
    rules.add_argument(
        "--scanner", "-s",
        choices=("security", "hipaa", "pci", "gdpr", "soc2", "owasp", "cis"),
        default=None,
        help="Filter by scanner.",
    )
    rules.add_argument(
        "--format", "-f", choices=("text", "json"), default="text",
        help="Output format (default: text).",
    )

    # --- scanners -----------------------------------------------------------
    sub.add_parser("scanners", help="Show which external scanners are installed, and how to add the rest.")

    # --- load ---------------------------------------------------------------
    load = sub.add_parser(
        "load", help="Measure how a running application copes with more and more users.",
        description="Sends read-only (GET) requests with Vegeta. Only test systems that you own: this can take one down.",
    )
    load.add_argument("urls", nargs="+", metavar="URL", help="Pages to request, on this machine unless --allow-host is given.")
    load.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                      help="Also allow this host. Repeat for more. Adds to LOAD_TEST_HOSTS.")
    load.add_argument("--users", default="1,5,10,25,50", help="Simulated users in each step (default: 1,5,10,25,50).")
    load.add_argument("--seconds", type=int, default=10, help="Length of each step (default: 10).")
    load.add_argument("--max-p95", type=int, default=500, metavar="MS",
                      help="95%% of the replies must be at least this fast (default: 500).")
    load.add_argument("--max-errors", type=float, default=1, metavar="PERCENT", help="Failed requests allowed (default: 1).")
    load.add_argument("--header", action="append", default=[], metavar="'NAME: VALUE'",
                      help="Send this header, such as a session cookie. Repeat for more.")
    load.add_argument("--format", "-f", choices=("text", "json"), default="text")
    load.add_argument("--output", "-o", default=None, help="Write to this file instead of stdout.")

    # --- version ------------------------------------------------------------
    sub.add_parser("version", help="Print Clarix version and exit.")

    return parser


def _filter_issues(issues, min_severity: str) -> list:
    threshold = SEVERITY_RANK[min_severity]
    return [i for i in issues if SEVERITY_RANK.get(i.severity.value, 0) >= threshold]


def _format_text(report, issues, *, use_color: bool) -> str:
    """Human-readable report: one block per finding plus a summary footer."""
    c_red = "\x1b[31m" if use_color else ""
    c_yellow = "\x1b[33m" if use_color else ""
    c_green = "\x1b[32m" if use_color else ""
    c_bold = "\x1b[1m" if use_color else ""
    c_dim = "\x1b[2m" if use_color else ""
    c_reset = "\x1b[0m" if use_color else ""

    sev_color = {
        "critical": c_red, "high": c_red,
        "medium": c_yellow, "low": c_yellow, "info": c_dim,
    }

    lines: list[str] = []
    lines.append(f"{c_bold}Clarix scan: {report.repo_name}{c_reset}")
    lines.append(f"{c_dim}files analyzed: {(report.metadata or {}).get('total_files_analyzed', 0)}  "
                 f"issues shown: {len(issues)}{c_reset}")
    if report.code_map:
        m = report.code_map
        lines.append(f"{c_dim}code map: {m.files:,} files, {m.links:,} imports between them, "
                     f"{m.circles} import circle{'' if m.circles == 1 else 's'}{c_reset}")
    for note in (report.coverage.notes if report.coverage else []):
        lines.append(f"{c_yellow}not checked: {note}{c_reset}")
    lines.append("")

    if not issues:
        lines.append(f"{c_green}No findings at or above the selected threshold.{c_reset}")
        return "\n".join(lines)

    for issue in issues:
        sev = issue.severity.value
        loc = f"{issue.file}" + (f":{issue.line}" if issue.line else "")
        lines.append(f"{sev_color.get(sev, '')}{sev.upper():>8s}{c_reset}  {c_bold}{issue.description}{c_reset}")
        lines.append(f"  {c_dim}at {loc}  [{issue.source}]{c_reset}")
        if getattr(issue, "rule_id", None):
            also = f" (also: {', '.join(issue.also_found_by)})" if issue.also_found_by else ""
            lines.append(f"  {c_dim}rule: {issue.rule_id}{also}{c_reset}")
        if issue.compliance_refs:
            lines.append(f"  {c_dim}compliance: {'; '.join(issue.compliance_refs)}{c_reset}")
        if issue.recommendation:
            lines.append(f"  fix: {issue.recommendation}")
        if getattr(issue, "code_snippet", None):
            lines.append(f"  {c_dim}```\n  {issue.code_snippet}\n  ```{c_reset}")
        lines.append("")

    return "\n".join(lines)


def _format_json(report, issues, min_severity: str) -> str:
    """Emit the same ProjectReport shape but with only the issues that passed the threshold."""
    keep_ids = {id(i) for i in issues}
    report_dict = report.model_dump(mode="json")
    report_dict["metadata"]["severity_threshold"] = min_severity
    report_dict["security_findings"] = [
        i.model_dump(mode="json") for i in (report.security_findings or []) if id(i) in keep_ids
    ]
    report_dict["file_analyses"] = [
        {**fa.model_dump(mode="json"),
         "issues": [i.model_dump(mode="json") for i in (fa.issues or []) if id(i) in keep_ids]}
        for fa in (report.file_analyses or [])
    ]
    report_dict["project_level_issues"] = [
        i.model_dump(mode="json") for i in (report.project_level_issues or []) if id(i) in keep_ids
    ]
    return json.dumps(report_dict, indent=2, ensure_ascii=False)


def _format_sarif(report, issues) -> str:
    from app.services.sarif import build_sarif
    # Build SARIF from a synthetic report containing only the filtered issues.
    # Easier: use the report but pre-filter by replacing the lists.
    keep = {id(i) for i in issues}
    report.security_findings = [i for i in report.security_findings if id(i) in keep]
    for fa in report.file_analyses:
        fa.issues = [i for i in fa.issues if id(i) in keep]
    report.project_level_issues = [i for i in report.project_level_issues if id(i) in keep]
    return json.dumps(build_sarif(report), ensure_ascii=False)


def _run_scan(args: argparse.Namespace) -> int:
    """Execute the `scan` subcommand. Returns the desired process exit code."""
    from app.core.config import settings  # local import — keep CLI importable without app init
    from app.services.analyzer import CodeAnalyzer
    from app.services.compare import compare, files_with_findings
    from app.services.external_scanners import select
    from app.services.file_utils import discover_files, no_files_message
    from app.services.ingestion import project_key
    from app.services.sarif import all_issues

    path = Path(args.path).resolve()
    if not path.exists() or not path.is_dir():
        print(f"error: path does not exist or is not a directory: {path}", file=sys.stderr)
        return EXIT_USAGE

    try:
        scanners = select(args.scanners if args.scanners is not None else settings.scanners)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_USAGE

    baseline = None
    if args.baseline:
        baseline = _read_report(args.baseline)
        if not baseline:
            return EXIT_USAGE

    max_size = args.max_file_size_kb if args.max_file_size_kb is not None else settings.max_static_file_size_kb

    try:
        discovery = discover_files(
            str(path),
            max_file_size_kb=max_size,
            max_files=args.max_files,
            include_hidden=args.include_hidden,
            exclude=args.exclude,
        )
    except Exception as e:
        print(f"error: failed to enumerate files: {e}", file=sys.stderr)
        return EXIT_SCAN_ERROR

    if not discovery.files:
        print(f"error: {no_files_message(discovery)}", file=sys.stderr)
        return EXIT_SCAN_ERROR

    analyzer = CodeAnalyzer(  # CLI is static-only by design
        project=project_key(args.path),
        llm_client=None,
        scanners=scanners,
        scanner_options={
            "max_file_size_kb": max_size, "timeout": settings.scanner_timeout_seconds, "exclude": args.exclude,
        },
    )
    try:
        report = analyzer.analyze_repo(
            repo_path=str(path),
            files=discovery.files,
            repo_name=path.name,
            source_type="local",
            mode="static",
            discovery=discovery,
            earlier_files=files_with_findings(baseline) if baseline else (),
        )
    except Exception as e:
        print(f"error: scan failed: {e}", file=sys.stderr)
        return EXIT_SCAN_ERROR

    issues = _filter_issues(all_issues(report), args.severity_threshold)

    if baseline:
        try:
            print(_summarize(compare(baseline, report)), file=sys.stderr)
        except ValueError as e:
            print(f"warning: cannot compare: {e}", file=sys.stderr)

    if args.output or args.format != "text":
        for note in (report.coverage.notes if report.coverage else []):
            print(f"warning: {note}", file=sys.stderr)

    if args.format == "text":
        text = _format_text(report, issues, use_color=sys.stdout.isatty() and not args.no_color)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
        else:
            print(text)
    elif args.format == "json":
        text = _format_json(report, issues, args.severity_threshold)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
        else:
            print(text)
    elif args.format == "sarif":
        text = _format_sarif(report, issues)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
        else:
            print(text)

    fail_on = args.fail_on or args.severity_threshold
    fail_rank = SEVERITY_RANK[fail_on]
    has_failing = any(SEVERITY_RANK.get(i.severity.value, 0) >= fail_rank for i in issues)
    return EXIT_FINDINGS if has_failing else EXIT_OK


def _read_report(path: str):
    """Load a JSON report, or print why it cannot be used and return None."""
    from app.services.compare import load_report
    try:
        return load_report(Path(path).read_text(encoding="utf-8"))
    except OSError as e:
        print(f"error: cannot read {path}: {e.strerror}", file=sys.stderr)
    except ValueError:
        print(f"error: {path} is not a Clarix JSON report. Make one with: clarix scan PATH --format json -o FILE",
              file=sys.stderr)
    return None


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        print(text)


def _summarize(comparison) -> str:
    return (f"Since {comparison.earlier.generated_at[:19]}: {len(comparison.fixed)} fixed, "
            f"{len(comparison.unconfirmed)} not confirmed as fixed, {len(comparison.accepted)} marked as false "
            f"positives, {len(comparison.remaining)} still open, {len(comparison.new)} new.")


def _run_plan(args: argparse.Namespace) -> int:
    from app.services.fix_plan import add_ai_steps, build_plan, plan_markdown
    from app.services.pipeline import ScanError, build_llm
    report = _read_report(args.report)
    if not report:
        return EXIT_USAGE
    plan = build_plan(report, args.framework)
    if args.ai:
        try:
            llm = build_llm(None, None)
        except (ScanError, ValueError):
            print("error: --ai needs LLM_PROVIDER and its API key, such as ANTHROPIC_API_KEY.", file=sys.stderr)
            return EXIT_USAGE
        print(f"Sending {plan.ai.tasks} tasks to {llm.model} in {plan.ai.requests} requests "
              f"(about {plan.ai.input_tokens:,} input tokens).", file=sys.stderr)
        add_ai_steps(plan, report, llm)
        if plan.ai.status == "failed":
            print(f"error: {plan.ai.error}", file=sys.stderr)
            return EXIT_SCAN_ERROR
        if plan.ai.status == "partial":
            planned = sum(t.planned_by_ai for t in plan.tasks)
            print(f"warning: {len(plan.tasks) - planned} of {len(plan.tasks)} tasks have built-in advice only. "
                  f"{plan.ai.error}".rstrip(), file=sys.stderr)
    _write(plan_markdown(plan) if args.format == "markdown" else plan.model_dump_json(indent=2), args.output)
    return EXIT_OK


def _run_compare(args: argparse.Namespace) -> int:
    from app.services.compare import compare
    earlier, later = _read_report(args.earlier), _read_report(args.later)
    if not earlier or not later:
        return EXIT_USAGE
    try:
        result = compare(earlier, later)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_USAGE
    if args.format == "json":
        _write(result.model_dump_json(indent=2), args.output)
    else:
        lines = [_summarize(result), *(f"note: {n}" for n in result.notes)]
        for title, items in (("New", result.new), ("Not confirmed as fixed", result.unconfirmed),
                             ("Still open", result.remaining), ("Fixed", result.fixed)):
            if items:
                lines += ["", f"{title}:"]
            for f in items:
                place = f.issue.file + (f":{f.issue.line}" if f.issue.line else "")
                lines.append(f"  {f.issue.severity.value.upper():>8s}  {place}  {f.issue.description}")
                if f.reason:
                    lines.append(f"            {f.reason}")
        _write("\n".join(lines), args.output)
    return EXIT_FINDINGS if result.new else EXIT_OK


def _run_audit(args: argparse.Namespace) -> int:
    from app.services.audit_report import build_audit_report
    from app.services.compare import compare
    from app.services.load_test import LoadTestResult
    report = _read_report(args.report)
    baseline = _read_report(args.baseline) if args.baseline else None
    if not report or (args.baseline and not baseline):
        return EXIT_USAGE
    load_test = None
    if args.load_test:
        try:
            load_test = LoadTestResult.model_validate_json(Path(args.load_test).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            print(f"error: {args.load_test} is not a load test result. Make one with: clarix load URL --format json -o FILE",
                  file=sys.stderr)
            return EXIT_USAGE
    try:
        page = build_audit_report(
            report, compare(baseline, report) if baseline else None, args.framework,
            hashlib.sha256(Path(args.report).read_bytes()).hexdigest(), load_test,
        )
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_USAGE
    _write(page, args.output)
    return EXIT_OK


def _run_load(args: argparse.Namespace) -> int:
    from pydantic import ValidationError

    from app.services.load_test import LOCAL_HOSTS, LoadTestError, LoadTestRequest, hosts_from_settings, run
    try:
        headers = {}
        for header in args.header:
            name, colon, value = header.partition(":")
            if not colon:
                raise ValueError("Write a header as 'NAME: VALUE'.")
            headers[name.strip()] = value.strip()
        request = LoadTestRequest(
            urls=args.urls, users=[int(n) for n in args.users.split(",")], seconds=args.seconds,
            max_p95_ms=args.max_p95, max_error_percent=args.max_errors, headers=headers,
        )
    except ValidationError as e:
        print(f"error: {e.errors()[0]['msg']}", file=sys.stderr)
        return EXIT_USAGE
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_USAGE
    try:
        result = run(request, [*LOCAL_HOSTS, *hosts_from_settings(), *args.allow_host],
                     on_progress=lambda message, *_: print(f"{message}...", file=sys.stderr))
    except LoadTestError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_SCAN_ERROR
    if args.format == "json":
        _write(result.model_dump_json(indent=2), args.output)
    else:
        lines = [f"{'users':>6} {'requests':>9} {'per second':>11} {'median':>9} {'95% within':>11} {'errors':>8}"]
        for s in result.steps:
            lines.append(f"{s.users:>6} {s.requests:>9,} {s.per_second:>11,.1f} {s.p50_ms:>6,.0f} ms {s.p95_ms:>8,.0f} ms "
                         f"{s.error_percent:>7g}%{'' if s.within_limits else '  over the limit'}")
            if len(s.pages) > 1:
                lines += [f"         {p.p95_ms:>8,.0f} ms  {p.error_percent:g}% errors  {p.url}" for p in s.pages]
        lines += [f"note: {n}" for n in result.notes]
        lines.append(f"Limits: 95% within {result.max_p95_ms:,} ms, at most {result.max_error_percent:g}% errors. "
                     + (f"Met up to {result.users_within_limits} user{'' if result.users_within_limits == 1 else 's'}." if result.users_within_limits else "Not met."))
        _write("\n".join(lines), args.output)
    return EXIT_OK if result.passed else EXIT_FINDINGS


def _run_scanners() -> int:
    from app.services.external_scanners import SCANNERS
    for s in SCANNERS:
        state = "installed" if s.command() else f"missing    install with: {s.install_command()}"
        print(f"{s.name:<12}  {s.license:<10}  {state}")
    return EXIT_OK


def _run_rules(args: argparse.Namespace) -> int:
    from app.services import rules_store
    rules = rules_store.get_all_rules()
    if args.scanner:
        rules = [r for r in rules if r.scanner == args.scanner]

    if args.format == "json":
        print(json.dumps([r.model_dump(mode="json") for r in rules], indent=2, ensure_ascii=False))
        return EXIT_OK

    if not rules:
        print(f"(no rules match scanner={args.scanner!r})")
        return EXIT_OK

    width = max(len(r.id) for r in rules)
    for r in rules:
        print(f"{r.id:<{width}}  {r.severity.value:<8}  {r.scanner:<6}  {r.name}")
    print(f"\n{len(rules)} rule(s).")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    from app.services.json_store import StoreError
    try:
        return _run(argv)
    except StoreError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_USAGE


def _run(argv: Sequence[str] | None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print(f"clarix {__version__}")
        return EXIT_OK
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "plan":
        return _run_plan(args)
    if args.command == "compare":
        return _run_compare(args)
    if args.command == "audit":
        return _run_audit(args)
    if args.command == "load":
        return _run_load(args)
    if args.command == "scanners":
        return _run_scanners()
    if args.command == "rules":
        return _run_rules(args)

    parser.print_help(sys.stderr)
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
