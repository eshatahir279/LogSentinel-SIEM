from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from correlator import AlertCorrelator, CorrelationResult
from detectors import DetectorConfig, ThreatDetectorEngine
from parser import LogParser, ParseStats
from reporter import build_report_payload, export_json, export_markdown


def collect_log_files(inputs: Sequence[Path]) -> list[Path]:
    collected: list[Path] = []
    seen: set[Path] = set()

    for raw_path in inputs:
        resolved = raw_path.resolve()
        if not resolved.exists():
            raise FileNotFoundError(f"Input path does not exist: {raw_path}")
        if resolved.is_file():
            if resolved not in seen:
                seen.add(resolved)
                collected.append(resolved)
        elif resolved.is_dir():
            for child in sorted(resolved.rglob("*")):
                if child.is_file() and child not in seen:
                    seen.add(child)
                    collected.append(child)

    return sorted(collected, key=lambda p: str(p))


def run_pipeline(
    log_files: Sequence[Path],
    detector_config: DetectorConfig,
    cooldown_seconds: int,
    default_year: Optional[int] = None,
) -> tuple[CorrelationResult, ParseStats]:
    parser = LogParser(default_year=default_year)
    detector = ThreatDetectorEngine(config=detector_config)
    correlator = AlertCorrelator(cooldown_seconds=cooldown_seconds)
    stats = ParseStats()

    event_stream = parser.iter_files_merged(log_files, stats=stats)
    finding_stream = detector.iter_detect(event_stream)
    correlation_result = correlator.correlate(finding_stream)
    return correlation_result, stats


def _format_console_summary(
    result: CorrelationResult,
    stats: ParseStats,
    file_count: int,
) -> str:
    lines = [
        "LogSentinel-SIEM Analysis Complete",
        "-" * 40,
        f"Files analyzed    : {file_count}",
        f"Lines processed   : {stats.total_lines}",
        f"Parsed events     : {stats.parsed_events}",
        f"Malformed skipped : {stats.malformed_lines}",
        f"Raw findings      : {result.total_findings}",
        f"Correlated alerts : {len(result.alerts)} ({result.suppressed_findings} duplicates suppressed)",
    ]

    if result.alerts:
        lines.append("")
        lines.append("Alerts:")
        for alert in result.alerts:
            mitre_ids = ",".join(t["id"] for t in alert.mitre_techniques)
            lines.append(
                f"  [{alert.severity:<8}] {alert.alert_id} | score={alert.risk_score:>3} | "
                f"{alert.entity_key:<22} | {mitre_ids:<11} | {alert.title}"
            )
    else:
        lines.append("")
        lines.append("No security alerts triggered.")

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    arg_parser = argparse.ArgumentParser(
        prog="logsentinel",
        description="LogSentinel-SIEM: Modular log analyzer and threat correlation CLI.",
    )
    arg_parser.add_argument(
        "inputs",
        nargs="*",
        type=Path,
        help="Log file(s) or directory(ies) to analyze.",
    )
    arg_parser.add_argument(
        "--demo",
        action="store_true",
        help="Analyze the built-in sample_logs/ fixture directory.",
    )
    arg_parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed SSH login threshold within the sliding window (default: 5).",
    )
    arg_parser.add_argument(
        "--window",
        type=int,
        default=120,
        help="Sliding window size in seconds (default: 120).",
    )
    arg_parser.add_argument(
        "--cooldown",
        type=int,
        default=300,
        help="Alert deduplication cooldown in seconds (default: 300).",
    )
    arg_parser.add_argument(
        "--login-after-failure-threshold",
        type=int,
        default=3,
        help="Minimum prior failures before a successful login triggers T1078 (default: 3).",
    )
    arg_parser.add_argument(
        "--web-error-threshold",
        type=int,
        default=10,
        help="HTTP 401/403/404 spike threshold within the window (default: 10).",
    )
    arg_parser.add_argument(
        "--year",
        type=int,
        default=None,
        help="Override default year for BSD syslog timestamps lacking a year.",
    )
    arg_parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Output path for structured JSON incident report.",
    )
    arg_parser.add_argument(
        "--md-out",
        type=Path,
        default=None,
        help="Output path for Markdown incident summary report.",
    )
    arg_parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress terminal summary output.",
    )
    return arg_parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    arg_parser = build_arg_parser()
    args = arg_parser.parse_args(argv)

    if args.threshold < 1:
        arg_parser.error("--threshold must be >= 1")
    if args.window < 1:
        arg_parser.error("--window must be >= 1")
    if args.cooldown < 0:
        arg_parser.error("--cooldown must be >= 0")
    if args.login_after_failure_threshold < 1:
        arg_parser.error("--login-after-failure-threshold must be >= 1")
    if args.web_error_threshold < 1:
        arg_parser.error("--web-error-threshold must be >= 1")

    input_paths: list[Path] = list(args.inputs)
    if args.demo:
        demo_dir = Path(__file__).resolve().parent / "sample_logs"
        input_paths.append(demo_dir)

    if not input_paths:
        arg_parser.print_help()
        return 2

    try:
        log_files = collect_log_files(input_paths)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if not log_files:
        print("Error: No log files found in the specified input paths.", file=sys.stderr)
        return 1

    detector_config = DetectorConfig(
        brute_force_threshold=args.threshold,
        window_seconds=args.window,
        login_after_failure_min_failures=args.login_after_failure_threshold,
        web_error_spike_threshold=args.web_error_threshold,
    )

    result, stats = run_pipeline(
        log_files=log_files,
        detector_config=detector_config,
        cooldown_seconds=args.cooldown,
        default_year=args.year,
    )

    config_summary = {
        "brute_force_threshold": args.threshold,
        "window_seconds": args.window,
        "cooldown_seconds": args.cooldown,
        "login_after_failure_threshold": args.login_after_failure_threshold,
        "web_error_threshold": args.web_error_threshold,
        "files_analyzed": [p.name for p in log_files],
    }
    payload = build_report_payload(result, stats, config_summary=config_summary)

    if args.json_out is not None:
        export_json(payload, output_path=args.json_out)
    if args.md_out is not None:
        export_markdown(payload, output_path=args.md_out)

    if not args.quiet:
        print(_format_console_summary(result, stats, len(log_files)))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
