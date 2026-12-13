"""PipelineGuard End-to-End Multi-Agent Triage Demonstration.

Simulates real-world failure scenarios across CI/CD stages and executes
the specialized triage agents with human-in-the-loop validation.
"""

import tempfile
import time
from pathlib import Path

from agents.orchestrator import TriageOrchestrator
from agents.schema import TriageRequest, TriageCategory
from agents.llm import LLMClient
from agents.store import TriageStore


def run_demo():
    print("\nPipelineGuard: Failure Triage Demo")
    print("=" * 40)

    with tempfile.TemporaryDirectory() as tmp_dir:
        orchestrator = TriageOrchestrator(
            llm=LLMClient(provider="fallback"),
            store=TriageStore(str(Path(tmp_dir) / "demo.db")),
        )
        _run_scenarios(orchestrator)


def _run_scenarios(orchestrator: TriageOrchestrator):

    scenarios = [
        {
            "name": "Scenario 1: Continuous Integration (Pytest Assertion Failure)",
            "category": TriageCategory.CI.value,
            "context": {
                "log": (
                    "FAILED tests/test_auth.py::test_login_invalid_credentials\n"
                    "tests/test_auth.py:45: in test_login_invalid_credentials\n"
                    "    assert response.status_code == 200\n"
                    "E   AssertionError: assert 401 == 200\n"
                )
            },
        },
        {
            "name": "Scenario 2: DevSecOps Vulnerability (Exposed API Token in Source)",
            "category": TriageCategory.SECURITY.value,
            "context": {
                "findings": [
                    {
                        "scanner": "gitleaks",
                        "finding_type": "secret",
                        "severity": "critical",
                        "title": "GitHub Personal Access Token exposed in config",
                        "file_path": "src/config.py",
                        "rule_id": "github-pat",
                        "line_start": 14,
                    }
                ]
            },
        },
        {
            "name": "Scenario 3: Kubernetes Deployment (PostgreSQL CrashLoopBackOff)",
            "category": TriageCategory.DEPLOYMENT.value,
            "context": {
                "chart_path": "charts/web-api",
                "events": [
                    {
                        "reason": "CrashLoopBackOff",
                        "message": "Back-off 5m0s restarting failed container web-api",
                    }
                ],
                "pod_log": "psycopg2.OperationalError: connection to server at 'postgres' failed: Connection refused",
                "exit_code": 1,
            },
        },
    ]

    for idx, sc in enumerate(scenarios, 1):
        print(f"\n[{idx}/3] {sc['name']}")
        print("-" * 40)

        req = TriageRequest(category=sc["category"], context=sc["context"])
        start = time.perf_counter()
        result = orchestrator.triage(req)
        elapsed = (time.perf_counter() - start) * 1000

        print(f"  Category:         {result.category.upper()}")
        print(f"  Triage ID:        {result.id}")
        print(f"  Status:           {result.status.upper()}")
        print(f"  Confidence:       {result.confidence * 100:.1f}%")
        print(f"  Inference Time:   {elapsed:.2f} ms")
        print(f"  Root Cause:       {result.root_cause}")
        print(f"  Suggested Fix:    {result.suggested_fix}")
        if result.proposed_patch:
            first_line = result.proposed_patch.splitlines()[0]
            print(f"  Proposed Patch:   {first_line}")
        if result.files_to_inspect:
            print(f"  Files to Inspect: {', '.join(result.files_to_inspect)}")

        approved = orchestrator.approve(result.id)
        if approved is None:
            raise RuntimeError(f"Unable to approve triage result {result.id}")
        print(f"  Updated Status:   {approved.status.upper()}")

    print("\nDemo completed.\n")


if __name__ == "__main__":
    run_demo()
