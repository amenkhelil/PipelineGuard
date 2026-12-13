"""Parser for SARIF-format reports (Gitleaks, Semgrep, Trivy, Checkov)."""

import json
import logging
from pathlib import Path
from typing import List
from urllib.parse import unquote

from normalizer.schema import Finding, Severity

logger = logging.getLogger(__name__)

SARIF_SEVERITY_MAP = {
    "error": Severity.HIGH.value,
    "warning": Severity.MEDIUM.value,
    "note": Severity.LOW.value,
    "none": Severity.INFO.value,
}

TRIVY_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL.value,
    "HIGH": Severity.HIGH.value,
    "MEDIUM": Severity.MEDIUM.value,
    "LOW": Severity.LOW.value,
}


def _extract_severity(result: dict, tool_name: str, rule: dict = None) -> str:
    """Extract severity from a SARIF result entry."""
    if tool_name == "gitleaks":
        return Severity.HIGH.value

    rule_level = (rule or {}).get("defaultConfiguration", {}).get("level")
    level = result.get("level") or rule_level or "warning"
    base = SARIF_SEVERITY_MAP.get(level, Severity.UNKNOWN.value)

    # Trivy embeds actual severity in properties or rule security-severity score
    props = result.get("properties") or {}
    if tool_name == "trivy":
        trivy_sev = props.get("severity", "")
        if trivy_sev in TRIVY_SEVERITY_MAP:
            return TRIVY_SEVERITY_MAP[trivy_sev]

    rule_props = (rule or {}).get("properties") or {}
    sec_score = rule_props.get("security-severity") or props.get("security-severity")
    if sec_score is not None:
        try:
            score = float(sec_score)
            if score >= 9.0:
                return Severity.CRITICAL.value
            if score >= 7.0:
                return Severity.HIGH.value
            if score >= 4.0:
                return Severity.MEDIUM.value
            return Severity.LOW.value
        except (TypeError, ValueError):
            pass

    return base


def _extract_location(result: dict) -> tuple:
    """Extract file path and line numbers from SARIF location."""
    locations = result.get("locations", [])
    if not locations:
        return "", 0, 0

    physical = locations[0].get("physicalLocation", {})
    artifact = physical.get("artifactLocation", {})
    file_path = unquote(artifact.get("uri", ""))
    if file_path.startswith("file://localhost/"):
        file_path = file_path[len("file://localhost/"):]
    elif file_path.startswith("file:///"):
        file_path = file_path[len("file:///"):]
    elif file_path.startswith("file://"):
        file_path = file_path[len("file://"):]

    region = physical.get("region", {})
    line_start = region.get("startLine", 0)
    line_end = region.get("endLine", line_start)

    return file_path, line_start, line_end


def _extract_cwe(result: dict, rule: dict = None) -> str:
    """Extract CWE identifier if present in tags or properties."""
    sources = []
    if result:
        sources.append(result.get("properties") or {})
    if rule:
        sources.append(rule.get("properties") or {})

    for props in sources:
        if "cwe" in props:
            cwe_val = props["cwe"]
            if isinstance(cwe_val, str):
                return cwe_val
            elif isinstance(cwe_val, list) and cwe_val:
                return str(cwe_val[0])
        tags = props.get("tags") or []
        for tag in tags:
            if isinstance(tag, str) and tag.upper().startswith("CWE"):
                return tag
    return ""


def _extract_cve(rule_id: str, result: dict, rule: dict = None) -> str:
    """Extract CVE identifier if rule ID or properties mention it."""
    if rule_id.upper().startswith("CVE-"):
        return rule_id

    sources = []
    if result:
        sources.append(result.get("properties") or {})
    if rule:
        sources.append(rule.get("properties") or {})

    for props in sources:
        if "cve" in props:
            cve_val = props["cve"]
            if isinstance(cve_val, str):
                return cve_val
            elif isinstance(cve_val, list) and cve_val:
                return str(cve_val[0])
        tags = props.get("tags") or []
        for tag in tags:
            if isinstance(tag, str) and tag.upper().startswith("CVE-"):
                return tag
    return ""


def _detect_tool_and_type(run: dict) -> tuple:
    """Detect tool name and finding type from a SARIF run."""
    tool_info = run.get("tool", {}).get("driver", {})
    tool_name = tool_info.get("name", "unknown").lower()

    if "semgrep" in tool_name:
        return "semgrep", "sast"
    elif "gitleaks" in tool_name:
        return "gitleaks", "secret"
    elif "trivy" in tool_name:
        return "trivy", "sca"
    elif "checkov" in tool_name:
        return "checkov", "iac"

    return tool_name, "unknown"


def _find_rule(rule_id: str, rules: list) -> dict:
    """Look up a rule by ID in the SARIF rules list."""
    for rule in rules:
        if rule.get("id") == rule_id:
            return rule
    return {}


def parse_sarif(file_path: str) -> List[Finding]:
    """Parse a SARIF file and return a list of normalized findings."""
    path = Path(file_path)
    if not path.exists():
        logger.warning("SARIF file not found: %s", file_path)
        return []

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Failed to parse SARIF file {file_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"SARIF report must be a JSON object: {file_path}")
    findings = []
    runs = data.get("runs", [])
    if not isinstance(runs, list):
        raise ValueError(f"SARIF 'runs' field must be an array: {file_path}")

    for run in runs:
        if not isinstance(run, dict):
            raise ValueError(f"SARIF runs must be JSON objects: {file_path}")
        tool_name, finding_type = _detect_tool_and_type(run)
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        results = run.get("results", [])

        logger.info(
            "Parsing %d results from %s", len(results), tool_name
        )

        for result in results:
            rule_id = result.get("ruleId") or ""
            rule = _find_rule(rule_id, rules)

            msg = result.get("message") or {}
            short_desc = (rule.get("shortDescription") or {}).get("text") or ""
            full_desc = (rule.get("fullDescription") or {}).get("text") or ""
            title = msg.get("text") or short_desc or rule_id
            description = full_desc or title

            fp, ls, le = _extract_location(result)
            severity = _extract_severity(result, tool_name, rule)
            cwe = _extract_cwe(result, rule)
            cve = _extract_cve(rule_id, result, rule)

            remediation = (rule.get("help") or {}).get("text") or ""

            finding = Finding(
                scanner=tool_name,
                finding_type=finding_type,
                severity=severity,
                title=title[:200],
                description=description[:500],
                file_path=fp,
                line_start=ls,
                line_end=le,
                rule_id=rule_id,
                cwe=cwe,
                cve=cve,
                remediation=remediation[:500],
            )
            findings.append(finding)

    logger.info("Parsed %d findings from %s", len(findings), path.name)
    return findings
