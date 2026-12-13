"""Parser for Gitleaks JSON report format."""

import json
import logging
from pathlib import Path
from typing import List

from normalizer.schema import Finding, Severity

logger = logging.getLogger(__name__)

GITLEAKS_SEVERITY_MAP = {
    "critical": Severity.CRITICAL.value,
    "high": Severity.HIGH.value,
    "medium": Severity.MEDIUM.value,
    "low": Severity.LOW.value,
    "info": Severity.INFO.value,
}


def _redact(secret: str) -> str:
    """Remove secret values from persisted scanner evidence."""
    return "[REDACTED]" if secret else ""


def parse_gitleaks(file_path: str) -> List[Finding]:
    """Parse a Gitleaks JSON report and return normalized findings."""
    path = Path(file_path)
    if not path.exists():
        logger.warning("Gitleaks report not found: %s", file_path)
        return []

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Failed to parse Gitleaks report {file_path}: {exc}") from exc

    if not isinstance(data, list):
        raise ValueError(f"Gitleaks report must be a JSON array: {file_path}")

    findings = []

    for entry in data:
        if not isinstance(entry, dict):
            raise ValueError(f"Gitleaks report entries must be JSON objects: {file_path}")
        rule_id = entry.get("RuleID", "unknown-rule")
        description = entry.get("Description", "Hardcoded secret detected")
        file_name = entry.get("File", "")
        line = entry.get("StartLine", 0)
        line_end = entry.get("EndLine", line)
        commit = entry.get("Commit", "")
        author = entry.get("Author", "")
        match_value = entry.get("Match", "")

        title = f"Secret detected: {rule_id}"

        evidence_parts = []
        if match_value:
            evidence_parts.append(f"Match: {_redact(match_value)}")
        if commit:
            evidence_parts.append(f"Commit: {commit[:8]}")
        if author:
            evidence_parts.append(f"Author: {author}")
        evidence = " | ".join(evidence_parts)

        remediation = (
            f"Remove or rotate the exposed {rule_id} credential. "
            "Purge it from git history using git-filter-repo or BFG. "
            "Rotate the secret immediately in the affected service."
        )

        raw_severity = str(entry.get("Severity", "")).strip().lower()
        severity = GITLEAKS_SEVERITY_MAP.get(raw_severity, Severity.HIGH.value)

        finding = Finding(
            scanner="gitleaks",
            finding_type="secret",
            severity=severity,
            title=title[:200],
            description=description[:500],
            file_path=file_name,
            line_start=line,
            line_end=line_end,
            rule_id=rule_id,
            raw_evidence=evidence[:500],
            remediation=remediation,
        )
        findings.append(finding)

    logger.info("Parsed %d findings from %s", len(findings), path.name)
    return findings
