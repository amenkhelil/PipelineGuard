"""Command-line interface for the PipelineGuard Findings Normalizer.

Usage:
    python -m normalizer.cli --reports-dir ./security-reports --run-id run-42
"""

import argparse
import logging
from pathlib import Path
from uuid import uuid4

from normalizer.parsers.sarif import parse_sarif
from normalizer.parsers.gitleaks import parse_gitleaks
from normalizer.dedup import deduplicate
from normalizer.store import FindingsStore

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("normalizer")

REPORT_FILE_MAP = {
    "gitleaks-report.json": "gitleaks",
    "gitleaks-results.sarif": "sarif",
    "semgrep-results.sarif": "sarif",
    "trivy-results.sarif": "sarif",
    "checkov-results.sarif": "sarif",
}


def discover_reports(reports_dir: str) -> dict:
    """Scan a directory for known report files."""
    reports_path = Path(reports_dir)
    found = {}

    if not reports_path.is_dir():
        raise FileNotFoundError(f"Reports directory does not exist: {reports_dir}")

    for file_name, parser_type in REPORT_FILE_MAP.items():
        file_path = reports_path / file_name
        if file_path.exists():
            found[file_name] = {
                "path": str(file_path),
                "parser": parser_type,
            }
            logger.info("Found report: %s", file_name)

    return found


def parse_all_reports(reports: dict):
    """Parse all discovered reports and return combined findings."""
    all_findings = []

    for file_name, info in reports.items():
        parser_type = info["parser"]
        file_path = info["path"]

        if parser_type == "gitleaks":
            findings = parse_gitleaks(file_path)
        elif parser_type == "sarif":
            findings = parse_sarif(file_path)
        else:
            logger.warning("No parser for: %s", file_name)
            continue

        all_findings.extend(findings)
        logger.info("%s: %d findings", file_name, len(findings))

    return all_findings


def print_summary(summary: dict):
    """Print a readable summary to stdout."""
    print("\n" + "=" * 55)
    print("  PipelineGuard Security Findings Summary")
    print("=" * 55)
    print(f"\n  Total findings: {summary['total']}")

    print("\n  By severity:")
    severity_order = ["critical", "high", "medium", "low", "info", "unknown"]
    for sev in severity_order:
        count = summary["by_severity"].get(sev, 0)
        if count > 0:
            print(f"    {sev.upper():>10}: {count}")

    print("\n  By scanner:")
    for scanner, count in sorted(summary["by_scanner"].items()):
        print(f"    {scanner:>10}: {count}")

    print("\n" + "=" * 55)


def main():
    parser = argparse.ArgumentParser(
        description="PipelineGuard Findings Normalizer",
    )
    parser.add_argument(
        "--reports-dir",
        required=True,
        help="Directory containing scanner report files",
    )
    parser.add_argument(
        "--db",
        default="findings.db",
        help="SQLite database path (default: findings.db)",
    )
    parser.add_argument(
        "--run-id",
        default="",
        help="Unique identifier for this pipeline run",
    )
    parser.add_argument(
        "--export-json",
        default="",
        help="Export findings to JSON file after processing",
    )

    args = parser.parse_args()

    reports = discover_reports(args.reports_dir)
    if not reports:
        logger.warning("No scanner reports found in %s", args.reports_dir)

    findings = parse_all_reports(reports)
    logger.info("Total raw findings: %d", len(findings))

    findings = deduplicate(findings)
    logger.info("After deduplication: %d findings", len(findings))
    run_id = args.run_id or uuid4().hex

    with FindingsStore(args.db) as store:
        store.insert_findings(findings, run_id=run_id)
        summary = store.get_summary(run_id=run_id)
        print_summary(summary)

        if args.export_json:
            export_path = Path(args.export_json)
            export_path.parent.mkdir(parents=True, exist_ok=True)
            json_output = store.export_json(run_id=run_id)
            export_path.write_text(json_output, encoding="utf-8")
            logger.info("Exported findings to %s", args.export_json)


if __name__ == "__main__":
    main()
