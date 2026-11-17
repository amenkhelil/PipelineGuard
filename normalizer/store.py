"""SQLite storage for normalized security findings."""

import json
import logging
import sqlite3
from pathlib import Path
from typing import List, Optional

from normalizer.schema import Finding

logger = logging.getLogger(__name__)

DEFAULT_DB_PATH = "findings.db"

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    scanner TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    file_path TEXT,
    line_start INTEGER DEFAULT 0,
    line_end INTEGER DEFAULT 0,
    rule_id TEXT,
    cwe TEXT,
    cve TEXT,
    confidence TEXT,
    raw_evidence TEXT,
    remediation TEXT,
    timestamp TEXT NOT NULL,
    run_id TEXT,
    UNIQUE(fingerprint, run_id)
)
"""

CREATE_INDEX = """
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_scanner ON findings(scanner);
CREATE INDEX IF NOT EXISTS idx_findings_type ON findings(finding_type);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
"""


class FindingsStore:
    """Manages SQLite persistence for security findings."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = db_path
        self._conn: Optional[sqlite3.Connection] = None

    def connect(self):
        """Open database connection and ensure schema exists."""
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(CREATE_TABLE)
        self._conn.executescript(CREATE_INDEX)
        self._conn.commit()
        logger.info("Connected to database: %s", self.db_path)

    def close(self):
        """Close database connection."""
        if self._conn:
            self._conn.close()
            self._conn = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def insert_findings(self, findings: List[Finding], run_id: str = ""):
        """Insert a batch of findings into the database.

        Skips duplicates within the same run (based on fingerprint + run_id).
        """
        if not self._conn:
            raise RuntimeError("Database not connected. Call connect() first.")

        inserted = 0
        skipped = 0

        for finding in findings:
            try:
                self._conn.execute(
                    """INSERT INTO findings
                    (fingerprint, scanner, finding_type, severity, title,
                     description, file_path, line_start, line_end, rule_id,
                     cwe, cve, confidence, raw_evidence, remediation,
                     timestamp, run_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        finding.fingerprint,
                        finding.scanner,
                        finding.finding_type,
                        finding.severity,
                        finding.title,
                        finding.description,
                        finding.file_path,
                        finding.line_start,
                        finding.line_end,
                        finding.rule_id,
                        finding.cwe,
                        finding.cve,
                        finding.confidence,
                        finding.raw_evidence,
                        finding.remediation,
                        finding.timestamp,
                        run_id,
                    ),
                )
                inserted += 1
            except sqlite3.IntegrityError:
                skipped += 1

        self._conn.commit()
        logger.info(
            "Inserted %d findings, skipped %d duplicates (run: %s)",
            inserted, skipped, run_id or "default",
        )

    def get_summary(self, run_id: str = "") -> dict:
        """Return a summary of findings grouped by severity and scanner."""
        if not self._conn:
            raise RuntimeError("Database not connected. Call connect() first.")

        where = "WHERE run_id = ?" if run_id else ""
        params = (run_id,) if run_id else ()

        by_severity = {}
        rows = self._conn.execute(
            f"SELECT severity, COUNT(*) as cnt FROM findings {where} GROUP BY severity",
            params,
        ).fetchall()
        for row in rows:
            by_severity[row["severity"]] = row["cnt"]

        by_scanner = {}
        rows = self._conn.execute(
            f"SELECT scanner, COUNT(*) as cnt FROM findings {where} GROUP BY scanner",
            params,
        ).fetchall()
        for row in rows:
            by_scanner[row["scanner"]] = row["cnt"]

        total = sum(by_severity.values())

        return {
            "total": total,
            "by_severity": by_severity,
            "by_scanner": by_scanner,
        }

    def get_findings(
        self,
        run_id: str = "",
        severity: str = "",
        scanner: str = "",
        limit: int = 100,
    ) -> List[dict]:
        """Query findings with optional filters."""
        if not self._conn:
            raise RuntimeError("Database not connected. Call connect() first.")

        conditions = []
        params = []

        if run_id:
            conditions.append("run_id = ?")
            params.append(run_id)
        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if scanner:
            conditions.append("scanner = ?")
            params.append(scanner)

        where = "WHERE " + " AND ".join(conditions) if conditions else ""
        params.append(limit)

        rows = self._conn.execute(
            f"SELECT * FROM findings {where} ORDER BY "
            "CASE severity "
            "  WHEN 'critical' THEN 1 "
            "  WHEN 'high' THEN 2 "
            "  WHEN 'medium' THEN 3 "
            "  WHEN 'low' THEN 4 "
            "  WHEN 'info' THEN 5 "
            "  ELSE 6 END, "
            "scanner ASC LIMIT ?",
            params,
        ).fetchall()

        return [dict(row) for row in rows]

    def export_json(self, run_id: str = "") -> str:
        """Export all findings for a run as JSON."""
        findings = self.get_findings(run_id=run_id, limit=10000)
        return json.dumps(findings, indent=2, default=str)
