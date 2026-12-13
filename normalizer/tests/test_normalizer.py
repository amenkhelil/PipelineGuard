"""Tests for the PipelineGuard Findings Normalizer."""

import json
import os
import tempfile
from pathlib import Path
import pytest

# Adjust path so normalizer can be imported from project root
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from normalizer.schema import Finding  # noqa: E402
from normalizer.parsers.sarif import parse_sarif  # noqa: E402
from normalizer.parsers.gitleaks import parse_gitleaks  # noqa: E402
from normalizer.dedup import deduplicate  # noqa: E402
from normalizer.store import FindingsStore  # noqa: E402

from normalizer.cli import discover_reports, main as normalizer_main  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


class TestFindingSchema:

    def test_finding_has_fingerprint(self):
        f = Finding(
            scanner="semgrep",
            finding_type="sast",
            severity="high",
            title="SQL Injection",
            description="User input in query",
            file_path="app.py",
            line_start=10,
            rule_id="sql-injection",
        )
        assert f.fingerprint
        assert len(f.fingerprint) == 64

    def test_same_inputs_produce_same_fingerprint(self):
        kwargs = dict(
            scanner="trivy",
            finding_type="sca",
            severity="critical",
            title="CVE-2024-1234",
            description="RCE in library",
            file_path="requirements.txt",
            line_start=1,
            rule_id="CVE-2024-1234",
        )
        f1 = Finding(**kwargs)
        f2 = Finding(**kwargs)
        assert f1.fingerprint == f2.fingerprint

    def test_different_lines_produce_different_fingerprints(self):
        base = dict(
            scanner="semgrep",
            finding_type="sast",
            severity="medium",
            title="XSS",
            description="XSS in template",
            file_path="app.py",
            rule_id="xss-rule",
        )
        f1 = Finding(**base, line_start=10)
        f2 = Finding(**base, line_start=20)
        assert f1.fingerprint != f2.fingerprint

    def test_to_dict(self):
        f = Finding(
            scanner="gitleaks",
            finding_type="secret",
            severity="high",
            title="API key exposed",
            description="Found hardcoded key",
        )
        d = f.to_dict()
        assert d["scanner"] == "gitleaks"
        assert d["finding_type"] == "secret"
        assert "timestamp" in d

    def test_to_json(self):
        f = Finding(
            scanner="checkov",
            finding_type="iac",
            severity="medium",
            title="Missing resource limits",
            description="No CPU limits set",
        )
        j = f.to_json()
        parsed = json.loads(j)
        assert parsed["scanner"] == "checkov"


class TestSarifParser:

    def test_discovers_gitleaks_sarif_report(self, tmp_path):
        (tmp_path / "gitleaks-results.sarif").write_text(
            '{"version":"2.1.0","runs":[]}', encoding="utf-8"
        )

        reports = discover_reports(str(tmp_path))

        assert reports["gitleaks-results.sarif"]["parser"] == "sarif"

    def test_parse_semgrep_sarif(self):
        findings = parse_sarif(str(FIXTURES / "semgrep-results.sarif"))
        assert len(findings) == 2
        assert findings[0].scanner == "semgrep"
        assert findings[0].finding_type == "sast"
        assert findings[0].file_path == "app/app.py"
        assert findings[0].line_start == 45
        assert findings[0].cwe == "CWE-79"

    def test_parse_trivy_sarif(self):
        findings = parse_sarif(str(FIXTURES / "trivy-results.sarif"))
        assert len(findings) == 1
        assert findings[0].scanner == "trivy"
        assert findings[0].finding_type == "sca"
        assert findings[0].severity == "critical"

    def test_parse_checkov_sarif(self):
        findings = parse_sarif(str(FIXTURES / "checkov-results.sarif"))
        assert len(findings) == 1
        assert findings[0].scanner == "checkov"
        assert findings[0].finding_type == "iac"
        assert findings[0].rule_id == "CKV_K8S_43"

    def test_parse_gitleaks_sarif(self):
        payload = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "Gitleaks", "rules": []}},
                "results": [{
                    "ruleId": "generic-api-key",
                    "level": "warning",
                    "message": {"text": "Potential secret detected: [REDACTED]"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "config/settings.env"},
                        "region": {"startLine": 4},
                    }}],
                }],
            }],
        }
        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as handle:
            json.dump(payload, handle)
            path = handle.name
        try:
            findings = parse_sarif(path)
        finally:
            os.unlink(path)

        assert len(findings) == 1
        assert findings[0].scanner == "gitleaks"
        assert findings[0].finding_type == "secret"
        assert findings[0].severity == "high"
        assert findings[0].file_path == "config/settings.env"
        assert "[REDACTED]" in findings[0].title

    def test_parse_missing_file(self):
        findings = parse_sarif("/nonexistent/path.sarif")
        assert findings == []

    def test_parse_invalid_json(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".sarif", delete=False
        ) as f:
            f.write("not valid json{{{")
            f.flush()
            with pytest.raises(ValueError, match="Failed to parse SARIF"):
                parse_sarif(f.name)
        os.unlink(f.name)

    def test_parse_null_metadata_fields(self):
        payload = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "Trivy", "rules": [
                    {"id": "CVE-2024-0001", "properties": {"security-severity": "9.8"}, "help": {"text": None}}
                ]}},
                "results": [{"ruleId": "CVE-2024-0001", "message": {"text": None}, "properties": None}],
            }],
        }
        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(payload, f)
            f.flush()
            findings = parse_sarif(f.name)
        os.unlink(f.name)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert findings[0].remediation == ""

    def test_strips_file_uri_prefix_from_sarif_location(self):
        payload = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "Semgrep", "rules": []}},
                "results": [{
                    "ruleId": "js.xss",
                    "message": {"text": "Unsafe DOM write"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "file:///src/routes/user%20page.ts"},
                        "region": {"startLine": 12},
                    }}],
                }],
            }],
        }
        with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False) as f:
            json.dump(payload, f)
            f.flush()
            findings = parse_sarif(f.name)
        os.unlink(f.name)
        assert findings[0].file_path == "src/routes/user page.ts"


class TestGitleaksParser:

    def test_parse_gitleaks_report(self):
        findings = parse_gitleaks(str(FIXTURES / "gitleaks-report.json"))
        assert len(findings) == 2
        assert findings[0].scanner == "gitleaks"
        assert findings[0].finding_type == "secret"
        assert findings[0].severity == "high"
        assert findings[0].rule_id == "generic-api-key"

    def test_respects_explicit_gitleaks_severity(self):
        payload = [{
            "RuleID": "private-key",
            "Description": "RSA private key",
            "File": "config/key.pem",
            "StartLine": 1,
            "Severity": "critical",
            "Match": "BEGIN RSA PRIVATE KEY",
        }]
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as handle:
            json.dump(payload, handle)
            path = handle.name
        try:
            findings = parse_gitleaks(path)
        finally:
            os.unlink(path)
        assert len(findings) == 1
        assert findings[0].severity == "critical"

    def test_secrets_are_redacted(self):
        findings = parse_gitleaks(str(FIXTURES / "gitleaks-report.json"))
        for f in findings:
            if f.raw_evidence:
                assert "AKIAIOSFODNN7EXAMPLE" not in f.raw_evidence
                assert "[REDACTED]" in f.raw_evidence

    def test_parse_missing_file(self):
        findings = parse_gitleaks("/nonexistent/report.json")
        assert findings == []

    def test_parse_empty_array(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as f:
            f.write("[]")
            f.flush()
            findings = parse_gitleaks(f.name)
        os.unlink(f.name)
        assert findings == []

    def test_parse_invalid_json_fails(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as handle:
            handle.write("{ invalid")
            handle.flush()
            with pytest.raises(ValueError, match="Failed to parse Gitleaks"):
                parse_gitleaks(handle.name)
        os.unlink(handle.name)


class TestDeduplication:

    def test_removes_exact_duplicates(self):
        f1 = Finding(
            scanner="semgrep", finding_type="sast", severity="high",
            title="XSS", description="XSS in template",
            file_path="app.py", line_start=10, rule_id="xss",
        )
        f2 = Finding(
            scanner="semgrep", finding_type="sast", severity="high",
            title="XSS", description="XSS in template",
            file_path="app.py", line_start=10, rule_id="xss",
        )
        result = deduplicate([f1, f2])
        assert len(result) == 1

    def test_removes_equivalent_findings_from_different_scanners(self):
        f1 = Finding(
            scanner="semgrep", finding_type="sast", severity="high",
            title="SQL injection", description="same issue",
            file_path="app.py", line_start=10, rule_id="sql-injection",
            cwe="CWE-89",
        )
        f2 = Finding(
            scanner="other-sast", finding_type="sast", severity="high",
            title="SQL injection", description="same issue",
            file_path="app.py", line_start=10, rule_id="sql-injection",
            cwe="CWE-89",
        )
        assert len(deduplicate([f1, f2])) == 1

    def test_keeps_distinct_findings(self):
        f1 = Finding(
            scanner="semgrep", finding_type="sast", severity="high",
            title="XSS", description="XSS", file_path="a.py",
            line_start=10, rule_id="xss",
        )
        f2 = Finding(
            scanner="trivy", finding_type="sca", severity="critical",
            title="CVE", description="RCE", file_path="req.txt",
            line_start=1, rule_id="CVE-1234",
        )
        result = deduplicate([f1, f2])
        assert len(result) == 2

    def test_empty_list(self):
        assert deduplicate([]) == []


class TestFindingsStore:

    def _make_finding(self, rule_id="test-rule", line=1, scanner="semgrep"):
        return Finding(
            scanner=scanner,
            finding_type="sast",
            severity="high",
            title=f"Finding {rule_id}",
            description="Test finding",
            file_path="app.py",
            line_start=line,
            rule_id=rule_id,
        )

    def test_insert_and_retrieve(self):
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            db_path = f.name

        try:
            with FindingsStore(db_path) as store:
                findings = [self._make_finding("r1", 10), self._make_finding("r2", 20)]
                store.insert_findings(findings, run_id="run-1")
                results = store.get_findings(run_id="run-1")
                assert len(results) == 2
        finally:
            os.unlink(db_path)

    def test_duplicate_skipped_same_run(self):
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            db_path = f.name

        try:
            with FindingsStore(db_path) as store:
                f1 = self._make_finding("r1", 10)
                f2 = self._make_finding("r1", 10)
                store.insert_findings([f1, f2], run_id="run-1")
                results = store.get_findings(run_id="run-1")
                assert len(results) == 1
        finally:
            os.unlink(db_path)

    def test_summary(self):
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            db_path = f.name

        try:
            with FindingsStore(db_path) as store:
                findings = [
                    self._make_finding("r1", 10, scanner="semgrep"),
                    self._make_finding("r2", 20, scanner="trivy"),
                    self._make_finding("r3", 30, scanner="trivy"),
                ]
                store.insert_findings(findings, run_id="run-1")
                summary = store.get_summary(run_id="run-1")
                assert summary["total"] == 3
                assert summary["by_scanner"]["semgrep"] == 1
                assert summary["by_scanner"]["trivy"] == 2
        finally:
            os.unlink(db_path)

    def test_export_json(self):
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            db_path = f.name

        try:
            with FindingsStore(db_path) as store:
                store.insert_findings(
                    [self._make_finding("r1", 10)], run_id="run-x"
                )
                exported = store.export_json(run_id="run-x")
                data = json.loads(exported)
                assert len(data) == 1
                assert data[0]["rule_id"] == "r1"
        finally:
            os.unlink(db_path)

    def test_severity_ordering(self):
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            db_path = f.name

        try:
            with FindingsStore(db_path) as store:
                findings = [
                    Finding(
                        scanner="s", finding_type="sast",
                        severity="low", title="Low",
                        description="", file_path="a.py",
                        line_start=1, rule_id="low-rule",
                    ),
                    Finding(
                        scanner="s", finding_type="sast",
                        severity="critical", title="Crit",
                        description="", file_path="b.py",
                        line_start=2, rule_id="crit-rule",
                    ),
                ]
                store.insert_findings(findings, run_id="run-1")
                results = store.get_findings(run_id="run-1")
                assert results[0]["severity"] == "critical"
                assert results[1]["severity"] == "low"
        finally:
            os.unlink(db_path)

    def test_cli_export_creates_missing_parent_directory(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp_dir:
            nested_out = Path(tmp_dir) / "nested" / "dir" / "findings.json"
            db_path = Path(tmp_dir) / "db" / "findings.db"
            proc = subprocess.run(
                [
                    sys.executable, "-m", "normalizer.cli",
                    "--reports-dir", str(FIXTURES),
                    "--db", str(db_path),
                    "--export-json", str(nested_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr
            assert nested_out.is_file()
            data = json.loads(nested_out.read_text(encoding="utf-8"))
            assert len(data) == 6


class TestNormalizerCLI:

    def test_default_run_id_scopes_each_scan(self, tmp_path, monkeypatch):
        import sqlite3

        empty_reports = tmp_path / "empty-reports"
        empty_reports.mkdir()
        db_path = tmp_path / "findings.db"
        export_path = tmp_path / "findings.json"
        arguments = [
            "normalizer",
            "--reports-dir", str(FIXTURES),
            "--db", str(db_path),
            "--export-json", str(export_path),
        ]
        monkeypatch.setattr(sys, "argv", arguments)
        normalizer_main()
        assert len(json.loads(export_path.read_text(encoding="utf-8"))) == 6

        arguments[2] = str(empty_reports)
        normalizer_main()

        assert json.loads(export_path.read_text(encoding="utf-8")) == []
        with sqlite3.connect(db_path) as connection:
            run_ids = connection.execute(
                "SELECT DISTINCT run_id FROM findings"
            ).fetchall()
        assert len(run_ids) == 1
        assert run_ids[0][0]

    def test_empty_reports_write_an_empty_json_export(self, tmp_path, monkeypatch):
        reports = tmp_path / "reports"
        reports.mkdir()
        export_path = tmp_path / "findings.json"
        monkeypatch.setattr(sys, "argv", [
            "normalizer",
            "--reports-dir", str(reports),
            "--db", str(tmp_path / "findings.db"),
            "--run-id", "run-empty",
            "--export-json", str(export_path),
        ])

        normalizer_main()

        assert json.loads(export_path.read_text(encoding="utf-8")) == []

    def test_missing_reports_directory_fails(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sys, "argv", [
            "normalizer",
            "--reports-dir", str(tmp_path / "missing"),
        ])
        with pytest.raises(FileNotFoundError, match="Reports directory does not exist"):
            normalizer_main()
