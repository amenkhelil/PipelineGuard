"""Read-only diagnostic tools for agent investigation."""

import re
import sqlite3
from typing import Dict, List, Any


def extract_pytest_failure(raw_log: str) -> Dict[str, Any]:
    """Parse pytest output to extract failing test names and assertions."""
    failing_tests = []
    error_summary = ""
    lines = raw_log.splitlines()

    for line in lines:
        if line.startswith("FAILED ") or line.startswith("ERROR "):
            parts = line.split(maxsplit=1)
            if len(parts) > 1:
                failing_tests.append(parts[1].split()[0])
        elif "AssertionError:" in line or "Exception:" in line or "Error:" in line:
            if not error_summary:
                error_summary = line.strip()

    file_matches = re.findall(r"([a-zA-Z0-9_\-/\\]+\.py):(\d+):", raw_log)
    referenced_files = list(dict.fromkeys([f"{m[0]}:{m[1]}" for m in file_matches]))

    return {
        "failing_tests": failing_tests,
        "error_summary": error_summary,
        "locations": referenced_files,
    }


SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info")


def query_findings(db_path: str, min_severity: str = "") -> List[Dict[str, Any]]:
    """Query normalized findings database for security issues."""
    try:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cols = {
            row[1] for row in cursor.execute("PRAGMA table_info(findings)").fetchall()
        }
        desired = [
            "scanner", "finding_type", "severity", "title",
            "file_path", "line_start", "rule_id", "cwe", "cve",
        ]
        selected = [c for c in desired if c in cols] or desired
        query = f"SELECT {', '.join(selected)} FROM findings "
        params = []
        if min_severity:
            target = min_severity.lower()
            if target in SEVERITY_LEVELS:
                allowed = SEVERITY_LEVELS[: SEVERITY_LEVELS.index(target) + 1]
                placeholders = ", ".join("?" for _ in allowed)
                query += f"WHERE LOWER(severity) IN ({placeholders}) "
                params.extend(allowed)
            else:
                query += "WHERE LOWER(severity) = ? "
                params.append(target)

        query += (
            "ORDER BY CASE LOWER(severity) "
            "WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 "
            "WHEN 'low' THEN 4 WHEN 'info' THEN 5 ELSE 6 END LIMIT 25"
        )
        rows = cursor.execute(query, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except (sqlite3.Error, OSError):
        return []


def parse_k8s_events(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Analyze Kubernetes pod event records to identify failure modes."""
    reasons = []
    critical_messages = []

    for ev in events:
        reason = ev.get("reason", "")
        message = ev.get("message", "")
        if reason in ("CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "OOMKilled", "FailedMount"):
            reasons.append(reason)
            critical_messages.append(message)

    return {
        "failure_reasons": list(set(reasons)),
        "messages": critical_messages[:5],
    }
