"""Unit tests for the multi-agent AI failure triage system."""

import email.message
import io
import json
import os
import sqlite3
import subprocess
import tempfile
from pathlib import Path

# Adjust path so agents can be imported from workspace root
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agents import api  # noqa: E402
from agents.schema import TriageRequest, TriageResult, TriageCategory, TriageStatus  # noqa: E402
from agents.tools import extract_pytest_failure, query_findings, parse_k8s_events  # noqa: E402
from agents.llm import LLMClient  # noqa: E402
from agents.ci_agent import CIFailureAgent  # noqa: E402
from agents.vuln_agent import VulnerabilityAgent  # noqa: E402
from agents.deploy_agent import DeploymentAgent  # noqa: E402
from agents.orchestrator import TriageOrchestrator  # noqa: E402
from agents.store import TriageStore  # noqa: E402
from agents.cli import build_context, format_step_summary  # noqa: E402
from agents.context import load_context, load_dotenv, sanitize_context  # noqa: E402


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


class TestTools:

    def test_context_redacts_common_secrets(self):
        context = sanitize_context({
            "log": "Authorization: Bearer ghp_1234567890abcdef",
            "nested": ["password=supersecretvalue"],
        })
        assert "ghp_" not in context["log"]
        assert "supersecretvalue" not in context["nested"][0]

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
        assert clean_empty.summary == "No security findings reported"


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
            ))
            first.approve(result.id, actor="reviewer@example.test")

            second = TriageOrchestrator(
                llm=LLMClient(provider="fallback"),
                store=TriageStore(db_path),
            )
            assert second.get(result.id).status == TriageStatus.APPROVED.value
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
                    "POST", f"/api/v1/triage/{triage_id}/approve", b"", auth, orch
                )
                assert a_code == 200
                assert json.loads(a_body)["status"] == "approved"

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
