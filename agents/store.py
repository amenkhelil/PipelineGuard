"""Durable SQLite storage for triage results and approval transitions."""

import json
import os
import sqlite3
from contextlib import contextmanager
from typing import Dict

from agents.schema import TriageResult


def _result_from_row(row) -> TriageResult:
    keys = row.keys()
    return TriageResult(
        category=row["category"],
        summary=row["summary"],
        root_cause=row["root_cause"],
        suggested_fix=row["suggested_fix"],
        confidence=row["confidence"],
        files_to_inspect=json.loads(row["files_to_inspect"]),
        proposed_patch=row["proposed_patch"] if "proposed_patch" in keys else "",
        provider_used=row["provider_used"] if "provider_used" in keys else "",
        id=row["id"],
        status=row["status"],
        created_at=row["created_at"],
        run_id=row["run_id"] if "run_id" in keys else "",
    )


CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS triage_results (
    id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    summary TEXT NOT NULL,
    root_cause TEXT NOT NULL,
    suggested_fix TEXT NOT NULL,
    confidence REAL NOT NULL,
    files_to_inspect TEXT NOT NULL,
    proposed_patch TEXT NOT NULL DEFAULT '',
    provider_used TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    run_id TEXT NOT NULL DEFAULT ''
)
"""

CREATE_AUDIT_TABLE = """
CREATE TABLE IF NOT EXISTS triage_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    triage_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL
)
"""


class TriageStore:
    """Persists triage results so approvals survive process restarts."""

    def __init__(self, db_path: str = ""):
        self.db_path = db_path or os.getenv("TRIAGE_DB_PATH", "triage.db")
        self._ensure_schema()

    @property
    def backend(self) -> str:
        return "sqlite"

    def health(self) -> bool:
        try:
            with self._connection() as connection:
                connection.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=15.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    def _ensure_schema(self):
        with self._connection() as connection:
            connection.execute(CREATE_TABLE)
            columns = {
                row["name"] for row in connection.execute(
                    "PRAGMA table_info(triage_results)"
                )
            }
            if "proposed_patch" not in columns:
                connection.execute(
                    "ALTER TABLE triage_results ADD COLUMN proposed_patch TEXT NOT NULL DEFAULT ''"
                )
            if "provider_used" not in columns:
                connection.execute(
                    "ALTER TABLE triage_results ADD COLUMN provider_used TEXT NOT NULL DEFAULT ''"
                )
            if "run_id" not in columns:
                connection.execute(
                    "ALTER TABLE triage_results ADD COLUMN run_id TEXT NOT NULL DEFAULT ''"
                )
            connection.execute(CREATE_AUDIT_TABLE)
            connection.commit()

    def save(self, result: TriageResult):
        with self._connection() as connection:
            connection.execute(
                """INSERT OR REPLACE INTO triage_results
                (id, category, summary, root_cause, suggested_fix, confidence,
                 files_to_inspect, proposed_patch, provider_used, status, created_at, run_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    result.id,
                    result.category,
                    result.summary,
                    result.root_cause,
                    result.suggested_fix,
                    result.confidence,
                    json.dumps(result.files_to_inspect),
                    result.proposed_patch,
                    result.provider_used,
                    result.status,
                    result.created_at,
                    result.run_id,
                ),
            )
            connection.commit()

    def load_all(self) -> Dict[str, TriageResult]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM triage_results ORDER BY created_at"
            ).fetchall()

        return {row["id"]: _result_from_row(row) for row in rows}

    def list_pending(self, limit: int = 200):
        """Return bounded pending triage records without loading full history."""
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM triage_results WHERE status = 'pending_approval' "
                "ORDER BY created_at LIMIT ?",
                (limit,),
            ).fetchall()
        return [_result_from_row(row) for row in rows]

    def get(self, triage_id: str):
        """Read one record from storage so multiple workers see fresh state."""
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM triage_results WHERE id = ?",
                (triage_id,),
            ).fetchone()
        if not row:
            return None
        return _result_from_row(row)

    def update_status(self, triage_id: str, status: str, actor: str = "system"):
        with self._connection() as connection:
            cursor = connection.execute(
                "UPDATE triage_results SET status = ? "
                "WHERE id = ? AND status = 'pending_approval'",
                (status, triage_id),
            )
            if cursor.rowcount != 1:
                return False
            connection.execute(
                """INSERT INTO triage_audit (triage_id, action, actor, created_at)
                VALUES (?, ?, ?, datetime('now'))""",
                (triage_id, status, actor),
            )
            connection.commit()
        return True


class PostgresTriageStore:
    """PostgreSQL-backed store for multi-runner deployments."""

    def __init__(self, database_url: str):
        try:
            import psycopg2
            from psycopg2.extras import RealDictCursor
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL support requires psycopg2-binary. "
                "Install agents/requirements.txt."
            ) from exc
        self._psycopg2 = psycopg2
        self._cursor_factory = RealDictCursor
        self.database_url = database_url
        self._ensure_schema()

    @property
    def backend(self) -> str:
        return "postgresql"

    def health(self) -> bool:
        try:
            with self._connection() as connection:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT 1")
            return True
        except self._psycopg2.Error:
            return False

    @contextmanager
    def _connection(self):
        connection = self._psycopg2.connect(self.database_url, connect_timeout=5)
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _ensure_schema(self):
        with self._connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(CREATE_TABLE.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY"))
                cursor.execute(CREATE_AUDIT_TABLE.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY"))
                cursor.execute(
                    "ALTER TABLE triage_results ADD COLUMN IF NOT EXISTS "
                    "proposed_patch TEXT NOT NULL DEFAULT ''"
                )
                cursor.execute(
                    "ALTER TABLE triage_results ADD COLUMN IF NOT EXISTS "
                    "provider_used TEXT NOT NULL DEFAULT ''"
                )
                cursor.execute(
                    "ALTER TABLE triage_results ADD COLUMN IF NOT EXISTS "
                    "run_id TEXT NOT NULL DEFAULT ''"
                )

    def save(self, result: TriageResult):
        with self._connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """INSERT INTO triage_results
                    (id, category, summary, root_cause, suggested_fix, confidence,
                     files_to_inspect, proposed_patch, provider_used, status, created_at, run_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (id) DO UPDATE SET
                    status = EXCLUDED.status,
                    summary = EXCLUDED.summary,
                    root_cause = EXCLUDED.root_cause,
                    suggested_fix = EXCLUDED.suggested_fix,
                    proposed_patch = EXCLUDED.proposed_patch,
                    provider_used = EXCLUDED.provider_used,
                    run_id = EXCLUDED.run_id""",
                    (
                        result.id, result.category, result.summary,
                        result.root_cause, result.suggested_fix, result.confidence,
                        json.dumps(result.files_to_inspect), result.proposed_patch,
                        result.provider_used, result.status, result.created_at, result.run_id,
                    ),
                )

    def load_all(self) -> Dict[str, TriageResult]:
        with self._connection() as connection:
            with connection.cursor(cursor_factory=self._cursor_factory) as cursor:
                cursor.execute("SELECT * FROM triage_results ORDER BY created_at")
                rows = cursor.fetchall()
        return {row["id"]: _result_from_row(row) for row in rows}

    def list_pending(self, limit: int = 200):
        """Return bounded pending triage records without loading full history."""
        with self._connection() as connection:
            with connection.cursor(cursor_factory=self._cursor_factory) as cursor:
                cursor.execute(
                    "SELECT * FROM triage_results WHERE status = 'pending_approval' "
                    "ORDER BY created_at LIMIT %s",
                    (limit,),
                )
                rows = cursor.fetchall()
        return [_result_from_row(row) for row in rows]

    def get(self, triage_id: str):
        with self._connection() as connection:
            with connection.cursor(cursor_factory=self._cursor_factory) as cursor:
                cursor.execute(
                    "SELECT * FROM triage_results WHERE id = %s",
                    (triage_id,),
                )
                row = cursor.fetchone()
        return _result_from_row(row) if row else None

    def update_status(self, triage_id: str, status: str, actor: str = "system"):
        with self._connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE triage_results SET status = %s "
                    "WHERE id = %s AND status = 'pending_approval'",
                    (status, triage_id),
                )
                if cursor.rowcount != 1:
                    return False
                cursor.execute(
                    """INSERT INTO triage_audit (triage_id, action, actor, created_at)
                    VALUES (%s, %s, %s, CURRENT_TIMESTAMP)""",
                    (triage_id, status, actor),
                )
        return True


def create_store():
    """Create the configured shared or local triage store."""
    database_url = os.getenv("TRIAGE_DATABASE_URL", "")
    if database_url.startswith(("postgresql://", "postgres://")):
        return PostgresTriageStore(database_url)
    return TriageStore()
