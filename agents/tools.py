"""Read-only diagnostic tools for agent investigation."""

import logging
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

from agents.context import redact_text

logger = logging.getLogger(__name__)


def extract_pytest_failure(raw_log: str) -> Dict[str, Any]:
    """Parse pytest output to extract failing test names and assertions."""
    failing_tests = []
    error_summary = ""
    failure_summary = ""
    lines = raw_log.splitlines()

    for line in lines:
        if line.startswith("FAILED ") or line.startswith("ERROR "):
            parts = line.split(maxsplit=1)
            if len(parts) > 1:
                failing_tests.append(parts[1].split()[0])
                if not failure_summary and " - " in line:
                    failure_summary = line.rsplit(" - ", 1)[1].strip()
        elif "AssertionError:" in line or "Exception:" in line or "Error:" in line:
            if not error_summary:
                error_summary = line.strip()

    file_matches = re.findall(r"([a-zA-Z0-9_\-/\\]+\.py):(\d+):", raw_log)
    referenced_files = list(dict.fromkeys([f"{m[0]}:{m[1]}" for m in file_matches]))

    return {
        "failing_tests": failing_tests,
        "error_summary": failure_summary or error_summary,
        "locations": referenced_files,
    }


SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info")


def query_findings(db_path: str, min_severity: str = "") -> List[Dict[str, Any]]:
    """Query normalized findings database for security issues."""
    if not db_path or not os.path.isfile(db_path):
        logger.error("Findings database does not exist: %s", db_path)
        raise RuntimeError(f"Unable to query findings database: {db_path}")
    conn = None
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
        if not cols:
            raise sqlite3.OperationalError("findings table is missing")
        selected = [c for c in desired if c in cols]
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
        return [dict(r) for r in rows]
    except (sqlite3.Error, OSError) as exc:
        logger.error("Unable to query findings database %s: %s", db_path, exc)
        raise RuntimeError(f"Unable to query findings database: {db_path}") from exc
    finally:
        if conn is not None:
            conn.close()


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


def extract_code_context(
    file_path: str,
    line_number: int = 0,
    radius: int = 8,
    root_dir: str = "",
) -> str:
    """Safely read bounded, secret-redacted source lines around a failure location."""
    if not file_path or ":" in file_path and file_path.endswith(":"):
        file_path = file_path.rstrip(":")
    if not file_path:
        return ""
    effective_root = root_dir or os.getenv("PIPELINEGUARD_WORKSPACE", ".")
    try:
        root = Path(effective_root).resolve()
        candidate = (root / file_path).resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file():
            return ""
        if candidate.stat().st_size > 512 * 1024:
            return ""
        lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if not lines:
        return ""

    if line_number and line_number > 0:
        start = max(1, line_number - radius)
        end = min(len(lines), line_number + radius)
    else:
        start = 1
        end = min(len(lines), radius * 2 + 1)

    snippet = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1))
    return redact_text(snippet)[:1500]
