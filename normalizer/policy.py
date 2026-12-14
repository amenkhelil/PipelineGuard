"""Enforce severity thresholds on normalized security findings."""

import argparse
import json
from pathlib import Path
from typing import List


BLOCKING_SEVERITIES = {"critical", "high"}


def parse_bool(value: str) -> bool:
    normalized = value.lower()
    if normalized in {"true", "1", "yes"}:
        return True
    if normalized in {"false", "0", "no"}:
        return False
    raise argparse.ArgumentTypeError(f"expected a boolean value, got {value!r}")


def find_blocking_findings(
    findings: List[dict],
    *,
    fail_on_sast: bool = True,
    fail_on_sca: bool = True,
    fail_on_iac: bool = True,
) -> List[dict]:
    """Return high and critical findings from enabled scanner categories."""
    enabled_types = set()
    if fail_on_sast:
        enabled_types.add("sast")
    if fail_on_sca:
        enabled_types.add("sca")
    if fail_on_iac:
        enabled_types.add("iac")

    blocking = []
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Each normalized finding must be a JSON object.")
        severity = str(finding.get("severity", "")).lower()
        if finding.get("finding_type") in enabled_types and severity in BLOCKING_SEVERITIES:
            blocking.append(finding)
    return blocking


def main() -> int:
    parser = argparse.ArgumentParser(description="Enforce PipelineGuard finding thresholds.")
    parser.add_argument("--findings", required=True, type=Path)
    parser.add_argument("--fail-on-sast", type=parse_bool, default=True)
    parser.add_argument("--fail-on-sca", type=parse_bool, default=True)
    parser.add_argument("--fail-on-iac", type=parse_bool, default=True)
    args = parser.parse_args()

    try:
        findings = json.loads(args.findings.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        parser.error(f"cannot read findings JSON: {exc}")

    if not isinstance(findings, list):
        parser.error("findings JSON must contain an array.")

    blocking = find_blocking_findings(
        findings,
        fail_on_sast=args.fail_on_sast,
        fail_on_sca=args.fail_on_sca,
        fail_on_iac=args.fail_on_iac,
    )
    if not blocking:
        print("Security policy passed: no high or critical SAST, SCA, or IaC findings.")
        return 0

    print(f"Security policy failed: {len(blocking)} high or critical finding(s).")
    for finding in blocking:
        location = finding.get("file_path") or "repository"
        line = finding.get("line_start")
        if line:
            location = f"{location}:{line}"
        print(
            f"- {str(finding.get('severity', 'unknown')).upper()} "
            f"{str(finding.get('finding_type', 'unknown')).upper()}: "
            f"{finding.get('title', 'Untitled finding')} ({location})"
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
