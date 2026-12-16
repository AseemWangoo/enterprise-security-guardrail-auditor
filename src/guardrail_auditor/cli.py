"""Command line interface: run the API and dashboard, or scan files.

    guardrail-auditor serve                  # start API + dashboard on http://127.0.0.1:8000
    guardrail-auditor scan samples/ --fail-on HIGH

With no arguments, 'serve' is assumed. Scan exit codes: 0 = passed, 1 = findings at or above
--fail-on, 2 = no file could be parsed.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from guardrail_auditor.parsers import SUPPORTED_EXTENSIONS
from guardrail_auditor.rules import Severity
from guardrail_auditor.rules.registry import SEVERITY_ORDER
from guardrail_auditor.services import analyse_paths


def _collect(paths: Sequence[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(
                sorted(p for p in path.rglob("*") if p.suffix.lower() in SUPPORTED_EXTENSIONS)
            )
        else:
            files.append(path)
    return files


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000


def serve(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, reload: bool = False) -> int:
    """Start the API and dashboard with uvicorn."""
    import uvicorn

    print(
        f"Guardrail Auditor starting: dashboard http://{host}:{port}/dashboard  "
        f"API docs http://{host}:{port}/docs",
        flush=True,
    )
    # Check and upgrade the database before uvicorn starts, so a schema mismatch ends with a
    # clear message and a non-zero exit instead of a traceback from the server process.
    from guardrail_auditor.config import Settings
    from guardrail_auditor.main import SchemaMismatchError, check_database

    try:
        check_database(Settings.from_env())
    except SchemaMismatchError as exc:
        print(f"Cannot start: {exc}", file=sys.stderr)
        return 3
    uvicorn.run(
        "guardrail_auditor.main:create_app",
        factory=True,
        host=host,
        port=port,
        reload=reload,
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list:
        args_list = ["serve"]
    parser = argparse.ArgumentParser(
        prog="guardrail-auditor",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)
    serve_parser = sub.add_parser("serve", help="Start the API and dashboard (default)")
    serve_parser.add_argument(
        "--host", default=DEFAULT_HOST, help="Bind address (default 127.0.0.1)"
    )
    serve_parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port (default 8000)")
    serve_parser.add_argument("--reload", action="store_true", help="Reload on code changes")
    scan = sub.add_parser("scan", help="Scan files or directories")
    scan.add_argument("paths", nargs="+", type=Path)
    scan.add_argument(
        "--fail-on",
        default="HIGH",
        choices=[s.value for s in Severity] + ["NONE"],
        help="Lowest severity that fails the run (default HIGH)",
    )
    scan.add_argument("--json", action="store_true", help="Print a JSON report")
    args = parser.parse_args(args_list)
    if args.command == "serve":
        return serve(args.host, args.port, args.reload)

    files = _collect(args.paths)
    analysis = analyse_paths(files)
    resources, findings, risk, errors = (
        analysis.resources,
        analysis.findings,
        analysis.risk,
        analysis.errors,
    )
    if args.json:
        report = {
            "risk_score": risk.score,
            "grade": risk.grade,
            "counts": risk.counts,
            "resources": len(resources),
            "errors": errors,
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(report, indent=2, default=str))
    else:
        print(
            f"Risk Score {risk.score}/100 (grade {risk.grade}) - {len(findings)} findings "
            f"across {len(resources)} resources"
        )
        for f in findings:
            loc = f"{f.source_file}:{f.line}" if f.line else f.source_file
            print(
                f"  [{f.severity.value:<8}] {f.rule_id} {f.resource_type}.{f.resource_name} "
                f"({loc}) - {f.message}"
            )
        for err in errors:
            print(f"  [ERROR   ] {err}", file=sys.stderr)

    if files and len(errors) == len(files):
        return 2
    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER[Severity(args.fail_on)]
        if any(SEVERITY_ORDER[f.severity] <= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
