from __future__ import annotations

import argparse
from pathlib import Path
import sys

from log_analyzer.detector import DetectionConfig, analyze_events
from log_analyzer.parser import parse_lines
from log_analyzer.reporter import write_alerts_csv, write_json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Analyze web access and Linux auth logs for security anomalies.",
    )
    parser.add_argument(
        "log_files",
        nargs="+",
        type=Path,
        help="Paths to log files (access.log, auth.log)",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=Path("reports/report.json"),
        help="Output path for JSON report",
    )
    parser.add_argument(
        "--csv-out",
        type=Path,
        default=Path("reports/alerts.csv"),
        help="Output path for CSV alerts report",
    )
    parser.add_argument("--ssh-fail-threshold", type=int, default=3)
    parser.add_argument("--web-4xx-threshold", type=int, default=5)
    parser.add_argument("--year", type=int, default=2026)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    all_lines: list[str] = []
    for path in args.log_files:
        if not path.is_file():
            print(f"[ERROR] File not found: {path}", file=sys.stderr)
            return 2
        all_lines.extend(path.read_text(encoding="utf-8", errors="replace").splitlines())

    events, skipped = parse_lines(all_lines, default_year=args.year)
    config = DetectionConfig(
        ssh_fail_threshold=args.ssh_fail_threshold,
        web_4xx_threshold=args.web_4xx_threshold,
    )
    report = analyze_events(events, config=config)
    report["skipped_lines"] = skipped

    json_path = write_json_report(report, args.json_out)
    csv_path = write_alerts_csv(report, args.csv_out)

    print(f"Parsed events: {report['total_events']} | Skipped lines: {skipped}")
    print(f"SSH failed logins: {report['total_ssh_failed_logins']} | Alerts: {len(report['alerts'])}")
    print(f"JSON report -> {json_path}")
    print(f"CSV alerts  -> {csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
