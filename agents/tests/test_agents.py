"""Unit tests for the multi-agent AI failure triage system."""

import email.message
import io
import json
import os
import sqlite3
import subprocess
import tempfile
from pathlib import Path
import pytest

# Adjust path so agents can be imported from workspace root
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agents import api  # noqa: E402
from agents.schema import TriageRequest, TriageResult, TriageCategory, TriageStatus  # noqa: E402
from agents.tools import extract_pytest_failure, query_findings, parse_k8s_events, extract_code_context  # noqa: E402
from agents.mcp_server import MCPServer  # noqa: E402
from agents.llm import LLMClient, parse_diagnosis, parse_patch  # noqa: E402
from agents.ci_agent import CIFailureAgent  # noqa: E402
from agents.vuln_agent import VulnerabilityAgent  # noqa: E402
from agents.deploy_agent import DeploymentAgent  # noqa: E402
from agents.orchestrator import TriageOrchestrator  # noqa: E402
from agents.store import TriageStore  # noqa: E402
from agents.cli import build_context, format_step_summary  # noqa: E402
from agents.context import load_context, load_dotenv, sanitize_context  # noqa: E402


class TestDiagnosisParsing:

    def test_parses_labeled_root_cause_and_fix(self):
        response = "Root cause: missing package.\nSuggested fix: add it to requirements."

        assert parse_diagnosis(response) == (
            "missing package.",
            "add it to requirements.",
        )

    def test_rejects_unstructured_response(self):
        assert parse_diagnosis("The test failed because a package is missing.") is None

    def test_parses_optional_proposed_patch_block(self):
        response = (
            "Root cause: missing dependency.\n"
            "Suggested fix: install pytest-cov.\n"
            "Proposed patch:\n```bash\npip install pytest-cov\n```"
        )
        assert parse_diagnosis(response) == (
            "missing dependency.",
            "install pytest-cov.",
        )
        assert parse_patch(response) == "pip install pytest-cov"


class TestSchema:

    def test_request_validation_valid(self):
        req = TriageRequest(category="ci", context={"log": "sample"})
        req.validate()

    def test_request_validation_invalid(self):
        req = TriageRequest(category="unknown_category", context={})
        try:
            req.validate()
            assert False, "Should have raised ValueError"
        except ValueError:
            pass

    def test_result_approval_flow(self):
        res = TriageResult(
            category="ci",
            summary="Test summary",
            root_cause="Test root cause",
            suggested_fix="Test fix",
            confidence=0.85,
        )
        assert res.status == TriageStatus.PENDING_APPROVAL.value
        res.approve()
        assert res.status == TriageStatus.APPROVED.value
        res.reject()
        assert res.status == TriageStatus.REJECTED.value

    def test_result_to_dict(self):
        res = TriageResult(
            category="security",
            summary="Vuln found",
            root_cause="CVE-2024",
            suggested_fix="Update",
            confidence=0.9,
        )
        d = res.to_dict()
        assert d["category"] == "security"
        assert d["confidence"] == 0.9
        assert "id" in d
        assert len(d["id"]) == 36


class TestTools:

    def test_context_redacts_common_secrets(self):
        gitlab_token = "glpat-" + "a" * 20
        context = sanitize_context({
            "log": "Authorization: Bearer abcdef1234567890",
            "nested": [
                "password=supersecretvalue",
                "AWS_SECRET_ACCESS_KEY=aws-secret-access-key-value",
                gitlab_token,
                "-----BEGIN PRIVATE KEY-----\nprivate-key-data\n-----END PRIVATE KEY-----",
            ],
        })
        assert "abcdef1234567890" not in context["log"]
        assert "supersecretvalue" not in context["nested"][0]
        assert "aws-secret-access-key-value" not in context["nested"][1]
        assert gitlab_token not in context["nested"][2]
        assert "private-key-data" not in context["nested"][3]

    def test_extract_pytest_failure(self):
        sample_log = """
============================= test session starts =============================
app/tests/test_auth.py:25: in test_login
    assert response.status_code == 200
E   AssertionError: assert 401 == 200
FAILED app/tests/test_auth.py::test_login - AssertionError: assert 401 == 200
=========================== 1 failed in 0.12s ===========================
"""
        diag = extract_pytest_failure(sample_log)
        assert "app/tests/test_auth.py::test_login" in diag["failing_tests"]
        assert "AssertionError" in diag["error_summary"]
        assert any("app/tests/test_auth.py:25" in loc for loc in diag["locations"])

    def test_pytest_failure_summary_takes_precedence_over_unrelated_log_errors(self):
        agent = CIFailureAgent(llm=LLMClient(provider="fallback"))
        raw_log = """
Earlier job output: sqlite3.OperationalError: no such table: users
=================================== FAILURES ===================================
________________ test_pipelineguard_detects_intentional_failure ________________
tests/test_pipelineguard_triage_failure.py:2: in test_pipelineguard_detects_intentional_failure
    assert "expected" == "actual"
E   AssertionError: intentional failure for PipelineGuard triage validation
FAILED tests/test_pipelineguard_triage_failure.py::test_pipelineguard_detects_intentional_failure - AssertionError: intentional failure for PipelineGuard triage validation
tests/test_pipelineguard_triage_failure.py       2      0   100%
app.py                                         202    132    35%
init_db.py                                      26     26     0%
"""
        result = agent.analyze({"log": raw_log})

        assert "AssertionError" in result.root_cause
        assert "database schema" not in result.root_cause
        assert "migration" not in result.suggested_fix
        assert result.files_to_inspect == ["tests/test_pipelineguard_triage_failure.py"]

    def test_pytest_operational_error_still_uses_database_diagnosis(self):
        agent = CIFailureAgent(llm=LLMClient(provider="fallback"))
        result = agent.analyze({
            "log": (
                "FAILED tests/test_db.py::test_query - "
                "sqlite3.OperationalError: no such table: users"
            )
        })

        assert "database schema" in result.root_cause
        assert "migration" in result.suggested_fix

    def test_query_findings(self):
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            db_path = f.name

        try:
            conn = sqlite3.connect(db_path)
            conn.execute("""
                CREATE TABLE findings (
                    id INTEGER PRIMARY KEY,
                    scanner TEXT, finding_type TEXT, severity TEXT,
                    title TEXT, file_path TEXT, line_start INT,
                    cwe TEXT, cve TEXT
                )
            """)
            conn.execute("""
                INSERT INTO findings (scanner, finding_type, severity, title, file_path, line_start, cwe, cve)
                VALUES ('semgrep', 'sast', 'high', 'SQLi', 'app.py', 10, 'CWE-89', '')
            """)
            conn.commit()
            conn.close()

            findings = query_findings(db_path)
            assert len(findings) == 1
            assert findings[0]["scanner"] == "semgrep"
            assert findings[0]["cwe"] == "CWE-89"
        finally:
            os.unlink(db_path)

    def test_query_findings_includes_rule_id_when_present(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / "findings.db")
            conn = sqlite3.connect(db_path)
            conn.execute("""
                CREATE TABLE findings (
                    id INTEGER PRIMARY KEY,
                    scanner TEXT, finding_type TEXT, severity TEXT,
                    title TEXT, file_path TEXT, line_start INT,
                    rule_id TEXT, cwe TEXT, cve TEXT
                )
            """)
            conn.execute("""
                INSERT INTO findings (scanner, finding_type, severity, title, file_path, line_start, rule_id, cwe, cve)
                VALUES ('gitleaks', 'secret', 'high', 'Exposed key', '.env', 1, 'aws-access-token', '', '')
            """)
            conn.commit()
            conn.close()
            findings = query_findings(db_path)
            assert findings[0]["rule_id"] == "aws-access-token"

    def test_query_findings_min_severity_returns_equal_or_higher(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / "sev.db")
            conn = sqlite3.connect(db_path)
            conn.execute("""
                CREATE TABLE findings (
                    id INTEGER PRIMARY KEY,
                    scanner TEXT, finding_type TEXT, severity TEXT,
                    title TEXT, file_path TEXT, line_start INT,
                    rule_id TEXT, cwe TEXT, cve TEXT
                )
            """)
            conn.executemany(
                """
                INSERT INTO findings
                (scanner, finding_type, severity, title, file_path, line_start, rule_id, cwe, cve)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    ("trivy", "sca", "medium", "Med issue", "req.txt", 1, "CVE-M", "", "CVE-M"),
                    ("trivy", "sca", "critical", "Crit issue", "req.txt", 2, "CVE-C", "", "CVE-C"),
                    ("semgrep", "sast", "high", "High issue", "app.py", 3, "xss", "CWE-79", ""),
                ],
            )
            conn.commit()
            conn.close()

            results = query_findings(db_path, min_severity="high")
            assert [r["severity"] for r in results] == ["critical", "high"]

    def test_query_findings_reports_invalid_database(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            missing_db = Path(tmp_dir) / "missing-findings-database.sqlite"
            with pytest.raises(RuntimeError, match="Unable to query findings database"):
                query_findings(str(missing_db))
            assert not missing_db.exists()

    def test_load_dotenv_sets_missing_variables_without_overwriting(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as handle:
            handle.write("# comment\nPG_TEST_NEW=from_dotenv\nPG_TEST_EXISTING=override\n")
            env_path = handle.name

        prev_pytest = os.environ.pop("PYTEST_CURRENT_TEST", None)
        prev_existing = os.environ.get("PG_TEST_EXISTING")
        os.environ["PG_TEST_EXISTING"] = "from_shell"
        try:
            load_dotenv(env_path)
            assert os.environ.get("PG_TEST_NEW") == "from_dotenv"
            assert os.environ.get("PG_TEST_EXISTING") == "from_shell"
        finally:
            os.environ.pop("PG_TEST_NEW", None)
            if prev_existing is None:
                os.environ.pop("PG_TEST_EXISTING", None)
            else:
                os.environ["PG_TEST_EXISTING"] = prev_existing
            if prev_pytest is not None:
                os.environ["PYTEST_CURRENT_TEST"] = prev_pytest
            os.unlink(env_path)

    def test_parse_k8s_events(self):
        events = [
            {"reason": "CrashLoopBackOff", "message": "Back-off 10s restarting failed container"},
            {"reason": "Pulled", "message": "Container image already present on machine"},
        ]
        diag = parse_k8s_events(events)
        assert "CrashLoopBackOff" in diag["failure_reasons"]
        assert len(diag["messages"]) == 1


class TestCIAgent:

    def test_analyze_pytest_failure(self):
        agent = CIFailureAgent(llm=LLMClient(provider="fallback"))
        raw_log = "FAILED app/tests/test_files.py::test_upload - AssertionError\napp/tests/test_files.py:40:"
        result = agent.analyze({"log": raw_log})

        assert result.category == "ci"
        assert "test_upload" in result.summary
        assert "app/tests/test_files.py" in result.files_to_inspect
        assert result.confidence >= 0.8

    def test_analyze_flake8_failure(self):
        agent = CIFailureAgent(llm=LLMClient(provider="fallback"))
        raw_log = "app/app.py:12:1: E302 expected 2 blank lines, found 1\nflake8 failed"
        result = agent.analyze({"log": raw_log})

        assert result.category == "ci"
        assert "PEP 8" in result.suggested_fix or "formatting" in result.suggested_fix

    def test_pytest_failure_mentioning_configuration_stays_test_failure(self):
        agent = CIFailureAgent(llm=LLMClient(provider="fallback"))
        raw_log = (
            "FAILED app/tests/test_config.py::test_configuration_default\n"
            "app/tests/test_config.py:14: AssertionError: expected configuration key"
        )
        result = agent.analyze({"log": raw_log})
        assert "test_configuration_default" in result.root_cause
        assert "AssertionError" in result.root_cause

    def test_analyze_node_and_go_failures(self):
        agent = CIFailureAgent(llm=LLMClient(provider="fallback"))

        node_res = agent.analyze({
            "log": "Error: Cannot find module 'zod'\nRequire stack:\n- src/routes/users.ts"
        })
        assert node_res.category == "ci"
        assert "zod" in node_res.root_cause
        assert "src/routes/users.ts" in node_res.files_to_inspect
        assert "npm install zod" in node_res.proposed_patch

        go_res = agent.analyze({
            "log": "--- FAIL: TestVerifyToken (0.01s)\n    auth_test.go:42: expected 200, got 401\nFAIL"
        })
        assert go_res.category == "ci"
        assert "TestVerifyToken" in go_res.root_cause
        assert "go test" in go_res.proposed_patch


class TestVulnAgent:

    def test_analyze_gitleaks_secret(self):
        agent = VulnerabilityAgent(llm=LLMClient(provider="fallback"))
        context = {
            "findings": [{
                "scanner": "gitleaks",
                "severity": "high",
                "rule_id": "aws-access-token",
                "title": "Secret detected: aws-access-token",
                "file_path": ".env",
            }]
        }
        result = agent.analyze(context)

        assert result.category == "security"
        assert "Hardcoded credential" in result.root_cause
        assert "rotate" in result.suggested_fix.lower()
        assert ".env" in result.files_to_inspect

    def test_analyze_cve_dependency(self):
        agent = VulnerabilityAgent(llm=LLMClient(provider="fallback"))
        context = {
            "findings": [{
                "scanner": "trivy",
                "severity": "critical",
                "cve": "CVE-2024-9999",
                "title": "Remote Code Execution in requests",
                "file_path": "requirements.txt",
            }]
        }
        result = agent.analyze(context)

        assert result.category == "security"
        assert "CVE-2024-9999" in result.root_cause
        assert "Upgrade" in result.suggested_fix

    def test_analyze_failure_log_when_findings_empty(self):
        agent = VulnerabilityAgent(llm=LLMClient(provider="fallback"))
        result = agent.analyze({
            "findings": [],
            "log": "semgrep scan exited with code 2 in app/app.py",
        })
        assert result.category == "security"
        assert "Semgrep" in result.root_cause
        assert "app/app.py" in result.files_to_inspect

        clean_empty = agent.analyze({})
        assert clean_empty.summary == "Security scan status unknown"


class TestDeployAgent:

    def test_analyze_crashloop_db_connection(self):
        agent = DeploymentAgent(llm=LLMClient(provider="fallback"))
        context = {
            "events": [{"reason": "CrashLoopBackOff", "message": "restarting"}],
            "pod_log": "psycopg2.OperationalError: connection to server at 'postgres' failed: Connection refused",
            "exit_code": 1,
        }
        result = agent.analyze(context)

        assert result.category == "deployment"
        assert "PostgreSQL" in result.root_cause or "database" in result.root_cause
        assert "DATABASE_URL" in result.suggested_fix

    def test_analyze_image_pull_failure(self):
        agent = DeploymentAgent(llm=LLMClient(provider="fallback"))
        context = {
            "events": [{"reason": "ImagePullBackOff", "message": "Failed to pull image non-existent:tag"}],
        }
        result = agent.analyze(context)

        assert result.category == "deployment"
        assert "image" in result.root_cause.lower()
        assert "image repository" in result.suggested_fix.lower()

    def test_analyze_raw_pod_log_failures(self):
        agent = DeploymentAgent(llm=LLMClient(provider="fallback"))
        img = agent.analyze({"pod_log": "Failed to pull image ghcr.io/org/app:v1 (ImagePullBackOff)"})
        oom = agent.analyze({"pod_log": "State: Terminated, Reason: OOMKilled, Exit Code: 137"})
        assert "pull" in img.root_cause.lower()
        assert "OOMKilled" in oom.root_cause

    def test_analyze_respects_custom_chart_path(self):
        agent = DeploymentAgent(llm=LLMClient(provider="fallback"))
        res = agent.analyze({
            "events": [{"reason": "OOMKilled", "message": "exceeded limit"}],
            "chart_path": "charts/orders-api",
        })
        assert "charts/orders-api/values.yaml" in res.files_to_inspect
        assert res.proposed_patch

    def test_analyze_generic_defaults_without_app_coupling(self):
        agent = DeploymentAgent(llm=LLMClient(provider="fallback"))
        res = agent.analyze({
            "events": [{"reason": "OOMKilled", "message": "exceeded limit"}],
        })
        assert res.files_to_inspect == ["values.yaml", "deployment.yaml"]
        assert "secureshare" not in res.suggested_fix.lower()
        assert "flask" not in res.suggested_fix.lower()
        assert "resources:" in res.proposed_patch


class TestOrchestrator:

    def test_end_to_end_triage_flow(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            orchestrator = TriageOrchestrator(
                llm=LLMClient(provider="fallback"),
                store=TriageStore(str(Path(tmp_dir) / "test.db")),
            )

            req = TriageRequest(
                category=TriageCategory.CI.value,
                context={"log": "FAILED app/tests/test_x.py::test_case - AssertionError"},
            )
            result = orchestrator.triage(req)

            assert result.id in orchestrator.history
            assert result.status == TriageStatus.PENDING_APPROVAL.value

            approved = orchestrator.approve(result.id)
            assert approved is not None
            assert approved.status == TriageStatus.APPROVED.value

    def test_triage_invalid_category(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            orchestrator = TriageOrchestrator(
                llm=LLMClient(provider="fallback"),
                store=TriageStore(str(Path(tmp_dir) / "test.db")),
            )
            req = TriageRequest(category="nonexistent", context={})
            try:
                orchestrator.triage(req)
                assert False, "Should have raised ValueError"
            except ValueError:
                pass

    def test_triage_result_survives_orchestrator_restart(self):
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as database:
            db_path = database.name
        database.close()
        try:
            first = TriageOrchestrator(
                llm=LLMClient(provider="fallback"),
                store=TriageStore(db_path),
            )
            result = first.triage(TriageRequest(
                category="ci",
                context={"log": "FAILED app/tests/test_x.py::test_case - AssertionError"},
                run_id="run-123",
            ))
            first.approve(result.id, actor="reviewer@example.test")

            second = TriageOrchestrator(
                llm=LLMClient(provider="fallback"),
                store=TriageStore(db_path),
            )
            assert second.get(result.id).status == TriageStatus.APPROVED.value
            assert second.get(result.id).run_id == "run-123"
            assert TriageStore(db_path).get(result.id).status == TriageStatus.APPROVED.value
            assert second.reject(result.id) is None
            connection = sqlite3.connect(db_path)
            try:
                audit = connection.execute(
                    "SELECT action, actor FROM triage_audit WHERE triage_id = ?",
                    (result.id,),
                ).fetchone()
            finally:
                connection.close()
            assert audit == ("approved", "reviewer@example.test")
        finally:
            os.unlink(db_path)

    def test_store_migrates_existing_sqlite_schema(self):
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as database:
            db_path = database.name
        connection = sqlite3.connect(db_path)
        connection.execute("""
            CREATE TABLE triage_results (
                id TEXT PRIMARY KEY, category TEXT NOT NULL, summary TEXT NOT NULL,
                root_cause TEXT NOT NULL, suggested_fix TEXT NOT NULL,
                confidence REAL NOT NULL, files_to_inspect TEXT NOT NULL,
                status TEXT NOT NULL, created_at TEXT NOT NULL
            )
        """)
        connection.commit()
        connection.close()
        try:
            store = TriageStore(db_path)
            connection = sqlite3.connect(db_path)
            try:
                columns = {
                    row[1] for row in connection.execute(
                        "PRAGMA table_info(triage_results)"
                    )
                }
            finally:
                connection.close()
            assert "run_id" in columns
            assert store.health()
        finally:
            os.unlink(db_path)

    def test_postgres_store_closes_connections_after_commit(self):
        from unittest.mock import MagicMock, patch
        import psycopg2
        from agents.store import PostgresTriageStore

        fake_conn = MagicMock()
        fake_cursor = MagicMock()
        fake_cursor.rowcount = 1
        fake_conn.cursor.return_value.__enter__.return_value = fake_cursor

        with patch.object(psycopg2, "connect", return_value=fake_conn) as mock_connect:
            store = PostgresTriageStore("postgresql://u:p@localhost:5432/db")
            res = TriageResult(
                category="ci", summary="s", root_cause="rc",
                suggested_fix="fix", confidence=0.9,
            )
            store.save(res)
            store.update_status(res.id, "approved", actor="tester")
            assert store.health() is True
            assert mock_connect.call_count == fake_conn.close.call_count == 4
            assert fake_conn.commit.call_count == 4
            assert all(
                call.kwargs["connect_timeout"] == 5
                for call in mock_connect.call_args_list
            )


class TestCLI:

    def test_build_context_ci_raw(self):
        ctx = build_context("ci", "raw log text")
        assert ctx["log"] == "raw log text"

    def test_build_context_ci_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
            f.write("FAILED test_foo - AssertionError")
            f.flush()
            ctx = build_context("ci", f.name)
        os.unlink(f.name)
        assert "FAILED test_foo" in ctx["log"]

    def test_build_context_security_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('[{"scanner": "gitleaks", "severity": "high"}]')
            f.flush()
            ctx = build_context("security", f.name)
        os.unlink(f.name)
        assert len(ctx["findings"]) == 1
        assert ctx["findings"][0]["scanner"] == "gitleaks"

    def test_build_context_rejects_malformed_security_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write("{ invalid")
            path = handle.name
        try:
            with pytest.raises(ValueError, match="Invalid findings JSON"):
                build_context("security", path)
        finally:
            os.unlink(path)

    def test_build_context_rejects_unrecognized_security_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({}, handle)
            path = handle.name
        try:
            with pytest.raises(ValueError, match="must contain 'findings' or 'log'"):
                build_context("security", path)
        finally:
            os.unlink(path)

    def test_format_step_summary(self):
        res = TriageResult(
            category="ci",
            summary="Failure",
            root_cause="AssertionError",
            suggested_fix="Fix logic",
            confidence=0.9,
            files_to_inspect=["app/app.py"],
        )
        md = format_step_summary(res)
        assert "PipelineGuard Failure Triage Report" in md
        assert "AssertionError" in md
        assert "`app/app.py`" in md
        assert "Recommendation withheld" in md

    def test_format_step_summary_escapes_untrusted_markdown(self):
        result = TriageResult(
            category="ci",
            summary="Failure",
            root_cause="bad\n## injected heading",
            suggested_fix="fix",
            confidence=0.5,
            files_to_inspect=["`[unsafe].py"],
        )
        summary = format_step_summary(result)
        assert "## injected heading" not in summary
        assert "\\`" in summary

    def test_load_context_json_without_log_key(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"events": [{"reason": "OOMKilled"}]}, f)
            path = f.name
        try:
            ctx = load_context("ci", path)
            assert ctx["events"][0]["reason"] == "OOMKilled"
            built = build_context("ci", path)
            assert built["log"] == ""
        finally:
            os.unlink(path)

    def test_cli_decision_without_output_markdown_and_output_markdown_standalone(self):
        res = TriageResult(
            category="security",
            summary="Exposed secret",
            root_cause="Secret leaked",
            suggested_fix="Rotate secret",
            confidence=0.95,
            files_to_inspect=["app.py"],
        )
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            pending_file = tmp / "pending.json"
            decided_file = tmp / "decided.json"
            md_file = tmp / "summary.md"
            cli_db = tmp / "cli.db"
            pending_file.write_text(json.dumps(res.to_dict()), encoding="utf-8")

            env = dict(os.environ, TRIAGE_DB_PATH=str(cli_db), LLM_PROVIDER="fallback")
            env.pop("TRIAGE_DATABASE_URL", None)

            proc_approve = subprocess.run(
                [
                    sys.executable, "-m", "agents.cli",
                    "--input", str(pending_file),
                    "--decision", "approve",
                    "--output", str(decided_file),
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            assert proc_approve.returncode == 0, proc_approve.stderr
            assert json.loads(decided_file.read_text(encoding="utf-8"))["status"] == "approved"

            proc_md = subprocess.run(
                [
                    sys.executable, "-m", "agents.cli",
                    "--category", "ci",
                    "--input", "FAILED tests/test_x.py::test_y - AssertionError",
                    "--output", str(pending_file),
                    "--output-markdown", str(md_file),
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            assert proc_md.returncode == 0, proc_md.stderr
            assert "PipelineGuard Failure Triage Report" in md_file.read_text(encoding="utf-8")

            proc_sync = subprocess.run(
                [
                    sys.executable, "-m", "agents.cli",
                    "--input", str(pending_file),
                    "--decision", "approve",
                    "--output", str(decided_file),
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            assert proc_sync.returncode == 0, proc_sync.stderr
            triage_id = json.loads(decided_file.read_text(encoding="utf-8"))["id"]
            assert TriageStore(str(cli_db)).get(triage_id).status == "approved"

    def test_build_context_security_log_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
            f.write("trivy-fs-scan failed while scanning app/requirements.txt\n")
            path = f.name
        try:
            ctx = build_context("security", path)
            assert "trivy-fs-scan" in ctx["log"]
        finally:
            os.unlink(path)

    def test_build_context_deployment_chart_path_and_patch_gating(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            diag_file = tmp / "k8s-diagnostics.json"
            diag_file.write_text(json.dumps({
                "chart_path": "charts/payments",
                "events": [{"reason": "OOMKilled", "message": "Memory limit exceeded"}],
                "pod_log": "",
            }), encoding="utf-8")

            ctx = build_context("deployment", str(diag_file))
            assert ctx["chart_path"] == "charts/payments"

            store = TriageStore(str(tmp / "triage.db"))
            orch = TriageOrchestrator(llm=LLMClient(provider="fallback"), store=store)
            pending = orch.triage(TriageRequest(category="deployment", context=ctx))
            assert "resources:" in pending.proposed_patch

            loaded = store.get(pending.id)
            assert loaded is not None and loaded.proposed_patch == pending.proposed_patch

            pending_md = format_step_summary(loaded)
            assert "Proposed Patch" not in pending_md
            assert "resources:" not in pending_md

            approved = orch.approve(pending.id)
            approved.proposed_patch = "```\necho fixed\n```"
            approved_md = format_step_summary(approved)
            assert "#### Proposed Patch" in approved_md
            assert "'''\necho fixed\n'''" in approved_md


class TestAPI:

    def _call(self, method, path, body, headers, orchestrator):
        api.orchestrator = orchestrator
        handler = object.__new__(api.AgentRequestHandler)
        handler.path = path
        handler.command = method
        handler.request_version = "HTTP/1.1"
        handler.client_address = ("127.0.0.1", 12345)
        msg = email.message.Message()
        for k, v in headers.items():
            msg[k] = v
        if body and "Content-Length" not in headers:
            msg["Content-Length"] = str(len(body))
        handler.headers = msg
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        status_holder = {}
        handler.send_response = lambda code, message=None: status_holder.__setitem__("code", code)
        handler.send_header = lambda k, v: None
        handler.end_headers = lambda: None
        getattr(handler, f"do_{method}")()
        raw = handler.wfile.getvalue().decode("utf-8")
        return status_holder["code"], raw

    def test_post_triage_rejects_malformed_inputs_with_400(self):
        prev_token = os.environ.get("AGENT_API_TOKEN")
        prev_orch = api.orchestrator
        os.environ["AGENT_API_TOKEN"] = "unit-test-token"
        try:
            with tempfile.TemporaryDirectory() as tmp_dir:
                orch = TriageOrchestrator(
                    llm=LLMClient(provider="fallback"),
                    store=TriageStore(str(Path(tmp_dir) / "api.db")),
                )
                auth = {"Authorization": "Bearer unit-test-token"}

                code1, _ = self._call("POST", "/api/v1/triage", b'["category"]', auth, orch)
                code2, _ = self._call(
                    "POST",
                    "/api/v1/triage",
                    json.dumps({"category": "ci", "context": None}).encode("utf-8"),
                    auth,
                    orch,
                )
                code3, _ = self._call(
                    "POST",
                    "/api/v1/triage",
                    b"{}",
                    {**auth, "Content-Length": "abc"},
                    orch,
                )
                code4, body4 = self._call("POST", "/api/v1/triage", b"{bad json", auth, orch)
                assert code1 == 400
                assert code2 == 400
                assert code3 == 400
                assert code4 == 400
                assert "Invalid JSON" in body4
        finally:
            api.orchestrator = prev_orch
            if prev_token is None:
                os.environ.pop("AGENT_API_TOKEN", None)
            else:
                os.environ["AGENT_API_TOKEN"] = prev_token

    def test_api_health_auth_and_approval_lifecycle(self):
        prev_token = os.environ.get("AGENT_API_TOKEN")
        prev_orch = api.orchestrator
        os.environ["AGENT_API_TOKEN"] = "unit-test-token"
        try:
            with tempfile.TemporaryDirectory() as tmp_dir:
                orch = TriageOrchestrator(
                    llm=LLMClient(provider="fallback"),
                    store=TriageStore(str(Path(tmp_dir) / "api.db")),
                )
                auth = {"Authorization": "Bearer unit-test-token"}

                h_code, _ = self._call("GET", "/health", b"", {}, orch)
                r_code, _ = self._call("GET", "/ready", b"", {}, orch)
                ui_code, ui_html = self._call("GET", "/review", b"", {}, orch)
                unauth_code, _ = self._call("GET", "/api/v1/triage/pending", b"", {}, orch)
                assert h_code == 200
                assert r_code == 200
                assert ui_code == 200 and "PipelineGuard" in ui_html
                assert unauth_code == 401

                c_code, c_body = self._call(
                    "POST",
                    "/api/v1/triage",
                    json.dumps({
                        "category": "ci",
                        "context": {"log": "FAILED tests/t.py::t1 - AssertionError"},
                    }).encode("utf-8"),
                    auth,
                    orch,
                )
                assert c_code == 201
                triage_id = json.loads(c_body)["id"]

                a_code, a_body = self._call(
                    "POST",
                    f"/api/v1/triage/{triage_id}/approve",
                    b"",
                    {**auth, "X-Actor": "forged-reviewer"},
                    orch,
                )
                assert a_code == 200
                assert json.loads(a_body)["status"] == "approved"
                connection = sqlite3.connect(Path(tmp_dir) / "api.db")
                try:
                    audit_actor = connection.execute(
                        "SELECT actor FROM triage_audit WHERE triage_id = ?",
                        (triage_id,),
                    ).fetchone()[0]
                finally:
                    connection.close()
                assert audit_actor == "api-user"

                second_code, second_body = self._call(
                    "POST",
                    "/api/v1/triage",
                    json.dumps({
                        "category": "ci",
                        "context": {"log": "FAILED tests/t.py::t2 - AssertionError"},
                    }).encode("utf-8"),
                    auth,
                    orch,
                )
                assert second_code == 201
                second_id = json.loads(second_body)["id"]
                reject_code, _ = self._call(
                    "POST",
                    f"/api/v1/triage/{second_id}/reject",
                    b"",
                    {**auth, "X-Actor": "forged-reviewer"},
                    orch,
                )
                assert reject_code == 200
                connection = sqlite3.connect(Path(tmp_dir) / "api.db")
                try:
                    reject_actor = connection.execute(
                        "SELECT actor FROM triage_audit WHERE triage_id = ?",
                        (second_id,),
                    ).fetchone()[0]
                finally:
                    connection.close()
                assert reject_actor == "api-user"

                dup_code, _ = self._call(
                    "POST", f"/api/v1/triage/{triage_id}/approve", b"", auth, orch
                )
                assert dup_code == 409

                p_code, p_body = self._call("GET", "/api/v1/triage/pending", b"", auth, orch)
                assert p_code == 200
                assert json.loads(p_body)["count"] == 0
        finally:
            api.orchestrator = prev_orch
            if prev_token is None:
                os.environ.pop("AGENT_API_TOKEN", None)
            else:
                os.environ["AGENT_API_TOKEN"] = prev_token

    def test_api_liveness_does_not_initialize_storage(self, monkeypatch):
        def fail_initialization():
            raise RuntimeError("database unavailable")

        monkeypatch.setattr(api, "get_orchestrator", fail_initialization)
        code, body = self._call("GET", "/health", b"", {}, None)
        assert code == 200
        assert json.loads(body)["status"] == "healthy"

    def test_api_starts_listening_before_storage_initialization(self, monkeypatch):
        monkeypatch.setenv("AGENT_API_TOKEN", "unit-test-token")
        monkeypatch.setattr(
            api,
            "get_orchestrator",
            lambda: pytest.fail("storage must not initialize before the server starts"),
        )

        class FakeServer:
            closed = False

            def serve_forever(self):
                return None

            def server_close(self):
                self.closed = True

        server = FakeServer()
        monkeypatch.setattr(
            api,
            "ThreadingHTTPServer",
            lambda address, handler: server,
        )

        api.run_server(port=0)

        assert server.closed

    def test_api_returns_service_unavailable_when_storage_cannot_initialize(self, monkeypatch):
        monkeypatch.setenv("AGENT_API_TOKEN", "unit-test-token")

        def fail_initialization():
            raise RuntimeError("database unavailable")

        monkeypatch.setattr(api, "get_orchestrator", fail_initialization)
        auth = {"Authorization": "Bearer unit-test-token"}

        get_code, _ = self._call(
            "GET", "/api/v1/triage/pending", b"", auth, None
        )
        post_code, _ = self._call(
            "POST",
            "/api/v1/triage",
            json.dumps({"category": "ci", "context": {"log": "failed"}}).encode("utf-8"),
            auth,
            None,
        )

        assert get_code == 503
        assert post_code == 503

    def test_api_readiness_reports_storage_initialization_failure(self, monkeypatch):
        def fail_initialization():
            raise RuntimeError("database unavailable")

        monkeypatch.setattr(api, "get_orchestrator", fail_initialization)
        code, body = self._call("GET", "/ready", b"", {}, None)
        assert code == 503
        assert json.loads(body)["status"] == "not_ready"


class TestMultiLLMCascade:

    def test_cloud_providers_require_explicit_opt_in(self, monkeypatch):
        monkeypatch.delenv("LLM_ALLOW_CLOUD", raising=False)
        monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
        monkeypatch.setenv("GITHUB_MODELS_TOKEN", "test-github-token")
        for provider in ("groq", "github"):
            client = LLMClient(provider=provider)
            assert client.generate("diagnose") == ""
            assert client.last_provider == "fallback"

    def test_provider_timeout_is_bounded_by_remaining_cascade_budget(self):
        from unittest.mock import patch

        client = LLMClient(provider="auto", providers=["ollama"], timeout=8)
        client.total_timeout = 1
        with patch("agents.llm.time.monotonic", side_effect=[10, 10.25]), patch.object(
            client, "_call_backend", return_value=None
        ) as call_backend:
            assert client.generate("diagnose") == ""
        assert call_backend.call_args.kwargs["timeout"] == pytest.approx(0.75)

    def test_cascade_falls_back_from_ollama_to_gemini_and_redacts_secrets(self):
        from unittest.mock import patch

        calls = []

        def fake_post(url, payload, headers, provider_label, timeout=None):
            calls.append((provider_label, payload))
            if provider_label == "ollama":
                return None
            if provider_label == "gemini":
                return {
                    "candidates": [{
                        "content": {
                            "parts": [{
                                "text": "Root cause: missing import.\nSuggested fix: install pyyaml.\nProposed patch:\npip install pyyaml"
                            }]
                        }
                    }]
                }
            return None

        prev_env = {k: os.environ.get(k) for k in ("LLM_ALLOW_CLOUD", "GEMINI_API_KEY")}
        os.environ["LLM_ALLOW_CLOUD"] = "true"
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        try:
            client = LLMClient(provider="auto", providers=["ollama", "gemini"])
            with patch.object(client, "_post_json", side_effect=fake_post):
                out = client.generate("token=supersecret12345 FAILED tests/x.py")
            assert "missing import" in out
            assert client.last_provider == "gemini"
            assert [c[0] for c in calls] == ["ollama", "gemini"]
            gemini_text = calls[1][1]["contents"][0]["parts"][0]["text"]
            assert "supersecret12345" not in gemini_text
            assert "[REDACTED]" in gemini_text
        finally:
            for k, v in prev_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_cloud_disabled_when_allow_cloud_is_false(self):
        from unittest.mock import patch

        prev_env = {k: os.environ.get(k) for k in ("LLM_ALLOW_CLOUD", "GROQ_API_KEY")}
        os.environ["LLM_ALLOW_CLOUD"] = "false"
        os.environ["GROQ_API_KEY"] = "test-groq-key"
        try:
            client = LLMClient(provider="auto", providers=["groq"])
            with patch.object(client, "_post_json") as mock_post:
                out = client.generate("FAILED tests/x.py")
            assert out == ""
            assert client.last_provider == "fallback"
            mock_post.assert_not_called()
        finally:
            for k, v in prev_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


class TestExtendedCapabilities:

    def test_extract_code_context_redacts_and_blocks_traversal(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            src = root / "src" / "app.py"
            src.parent.mkdir(parents=True)
            src.write_text(
                "line1\nAPI_KEY=mysecretvalue123\ndef broken():\n    assert False\n",
                encoding="utf-8",
            )
            snippet = extract_code_context("src/app.py", line_number=3, radius=2, root_dir=str(root))
            assert "broken()" in snippet
            assert "mysecretvalue123" not in snippet
            assert "[REDACTED]" in snippet
            assert extract_code_context("../outside.py", root_dir=str(root)) == ""

    def test_deploy_agent_diagnoses_helm_lint_failure(self):
        agent = DeploymentAgent(llm=LLMClient(provider="fallback"))
        res = agent.analyze({
            "pod_log": "Error: YAML parse error on chart/templates/deploy.yaml: helm lint failed",
            "chart_path": "charts/api",
            "exit_code": 1,
        })
        assert "helm" in res.root_cause.lower()
        assert "crashed" not in res.root_cause.lower()
        assert "helm lint charts/api" in res.proposed_patch

    def test_empty_security_context_is_not_reported_as_clean(self):
        agent = VulnerabilityAgent(llm=LLMClient(provider="fallback"))
        result = agent.analyze({})
        assert result.confidence < 1
        assert "cannot be confirmed" in result.root_cause

    def test_explicitly_completed_empty_security_scan_is_reported_as_clean(self):
        agent = VulnerabilityAgent(llm=LLMClient(provider="fallback"))
        result = agent.analyze({"scan_complete": True})
        assert result.confidence == 1
        assert "reported no actionable findings" in result.root_cause

    def test_ci_agent_preserves_assertion_even_with_timeout_variable_name(self):
        agent = CIFailureAgent(llm=LLMClient(provider="fallback"))
        res = agent.analyze({
            "log": (
                "FAILED tests/test_http.py::test_client_timeout\n"
                "tests/test_http.py:18: in test_client_timeout\n"
                "E   AssertionError: assert timeout == 10\n"
            )
        })
        assert "test_client_timeout" in res.root_cause
        assert "AssertionError" in res.root_cause
        assert "execution timeout" not in res.root_cause.lower()

    def test_orchestrator_pending_and_provider_tracking(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = str(Path(tmp_dir) / "orch.db")
            first = TriageOrchestrator(llm=LLMClient(provider="fallback"), store=TriageStore(db_path))
            res = first.triage(TriageRequest(category="ci", context={"log": "FAILED tests/a.py::test_b"}))
            assert res.provider_used == "fallback"

            second = TriageOrchestrator(llm=LLMClient(provider="fallback"), store=TriageStore(db_path))
            assert second.history == {}
            pending = second.list_pending()
            assert len(pending) == 1
            assert pending[0].id == res.id
            assert pending[0].provider_used == "fallback"


class TestMCPServer:

    def test_mcp_initialize_list_triage_and_approval_flow(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            store = TriageStore(str(Path(tmp_dir) / "mcp.db"))
            orch = TriageOrchestrator(llm=LLMClient(provider="fallback"), store=store)
            server = MCPServer(orchestrator=orch)

            init = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert init["result"]["serverInfo"]["name"] == "pipelineguard"

            tools_resp = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
            assert {"list_pending_triages", "get_triage", "decide_triage", "query_security_findings", "triage_failure"} <= tool_names

            triaged = server.handle_message({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "triage_failure",
                    "arguments": {"category": "ci", "context": {"log": "FAILED tests/t.py::test_one"}},
                },
            })
            payload = json.loads(triaged["result"]["content"][0]["text"])
            triage_id = payload["id"]

            pending = server.handle_message({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "list_pending_triages", "arguments": {}},
            })
            assert json.loads(pending["result"]["content"][0]["text"])["count"] == 1

            decided = server.handle_message({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "decide_triage",
                    "arguments": {
                        "triage_id": triage_id,
                        "decision": "approve",
                        "actor": "forged-reviewer",
                    },
                },
            })
            assert json.loads(decided["result"]["content"][0]["text"])["status"] == "approved"
            connection = sqlite3.connect(str(Path(tmp_dir) / "mcp.db"))
            try:
                audit_actor = connection.execute(
                    "SELECT actor FROM triage_audit WHERE triage_id = ?",
                    (triage_id,),
                ).fetchone()[0]
            finally:
                connection.close()
            assert audit_actor == "mcp-client"

            unknown = server.handle_message({"jsonrpc": "2.0", "id": 6, "method": "unknown/method", "params": {}})
            assert unknown["error"]["code"] == -32601

    def test_mcp_clamps_pending_limit_and_cli_ignores_extra_fields(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            store = TriageStore(str(tmp / "mcp2.db"))
            orch = TriageOrchestrator(llm=LLMClient(provider="fallback"), store=store)
            server = MCPServer(orchestrator=orch)

            r1 = orch.triage(TriageRequest(category="ci", context={"log": "FAILED tests/t.py::t1"}))
            orch.triage(TriageRequest(category="ci", context={"log": "FAILED tests/t.py::t2"}))

            clamped = server.handle_message({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "list_pending_triages", "arguments": {"limit": -1}},
            })
            assert json.loads(clamped["result"]["content"][0]["text"])["count"] == 1

            artifact = tmp / "extra.json"
            decided_out = tmp / "decided.json"
            payload = {**r1.to_dict(), "schema_version": "future-v2"}
            artifact.write_text(json.dumps(payload), encoding="utf-8")

            env = dict(os.environ, TRIAGE_DB_PATH=str(tmp / "mcp2.db"), LLM_PROVIDER="fallback")
            env.pop("TRIAGE_DATABASE_URL", None)
            proc = subprocess.run(
                [sys.executable, "-m", "agents.cli", "--input", str(artifact), "--decision", "approve", "--output", str(decided_out)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr
            assert json.loads(decided_out.read_text(encoding="utf-8"))["status"] == "approved"

    def test_ci_agent_skips_venv_paths_resolves_workspace_and_ruff_patch(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            ws = Path(tmp_dir)
            go_file = ws / "auth_test.go"
            go_file.write_text("\n".join(f"// line {i}" for i in range(1, 20)) + "\nreturn err\n", encoding="utf-8")

            prev_ws = os.environ.get("PIPELINEGUARD_WORKSPACE")
            os.environ["PIPELINEGUARD_WORKSPACE"] = str(ws)
            try:
                assert "line 15" in extract_code_context("auth_test.go", line_number=18, radius=3)
            finally:
                if prev_ws is None:
                    os.environ.pop("PIPELINEGUARD_WORKSPACE", None)
                else:
                    os.environ["PIPELINEGUARD_WORKSPACE"] = prev_ws

            agent = CIFailureAgent(llm=LLMClient(provider="fallback"))
            trace = agent.analyze({
                "log": (
                    "FAILED tests/test_ok.py::test_x\n"
                    ".venv/lib/python3.11/site-packages/pkg/mod.py:99: in call\n"
                    "src/service.py:14: in broken\n"
                    "E   AssertionError: assert 1 == 2\n"
                )
            })
            assert trace.files_to_inspect[0] == "src/service.py"

            ruff_res = agent.analyze({"log": "src/main.py:4:1: F401 unused import\nruff exited with code 1"})
            assert ruff_res.proposed_patch == "ruff check ."

    def test_llm_logs_warning_when_cloud_key_present_but_cloud_disabled(self, caplog):
        prev_env = {k: os.environ.get(k) for k in ("LLM_ALLOW_CLOUD", "GEMINI_API_KEY")}
        os.environ["LLM_ALLOW_CLOUD"] = "false"
        os.environ["GEMINI_API_KEY"] = "test-key"
        try:
            with caplog.at_level("WARNING"):
                client = LLMClient(provider="auto", providers=["gemini"])
                assert client.generate("FAILED tests/x.py") == ""
            assert "LLM_ALLOW_CLOUD is disabled" in caplog.text
        finally:
            for k, v in prev_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
