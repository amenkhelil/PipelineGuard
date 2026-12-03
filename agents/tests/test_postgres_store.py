import os
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from agents.schema import TriageResult
from agents.store import PostgresTriageStore


DATABASE_URL = os.getenv("TRIAGE_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL or not DATABASE_URL.startswith(("postgresql://", "postgres://")),
    reason="Set TRIAGE_DATABASE_URL to run PostgreSQL integration tests",
)


def test_postgres_round_trip_and_audit():
    store = PostgresTriageStore(DATABASE_URL)
    result = TriageResult(
        id="postgres-integration-" + uuid4().hex,
        category="ci",
        summary="Database integration test",
        root_cause="A test fixture failed",
        suggested_fix="Repair the fixture",
        confidence=0.9,
        files_to_inspect=["tests/example.py"],
    )
    store.save(result)
    assert store.health()
    assert store.get(result.id).summary == result.summary

    store.update_status(result.id, "approved", actor="integration-test")
    assert store.get(result.id).status == "approved"
    with store._connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT action, actor FROM triage_audit "
                "WHERE triage_id = %s ORDER BY id DESC LIMIT 1",
                (result.id,),
            )
            row = cursor.fetchone()
            assert row == ("approved", "integration-test")


def test_postgres_approval_is_atomic_between_workers():
    result_id = "postgres-concurrency-" + uuid4().hex
    seed = PostgresTriageStore(DATABASE_URL)
    seed.save(TriageResult(
        id=result_id,
        category="ci",
        summary="Concurrent approval test",
        root_cause="A test fixture failed",
        suggested_fix="Repair the fixture",
        confidence=0.9,
    ))

    def approve(actor):
        return PostgresTriageStore(DATABASE_URL).update_status(
            result_id, "approved", actor=actor
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(approve, ["worker-a", "worker-b"]))

    assert sorted(outcomes) == [False, True]
    with seed._connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT COUNT(*) FROM triage_audit "
                "WHERE triage_id = %s AND action = 'approved'",
                (result_id,),
            )
            assert cursor.fetchone()[0] == 1
