"""Controlled benchmark dataset consisting of 20 failure scenarios across CI, Security, and Deployment."""

from dataclasses import dataclass
import json
import os
import urllib.request
from pathlib import Path
from typing import Dict, List, Any


@dataclass
class FailureScenario:
    id: str
    category: str
    title: str
    context: Dict[str, Any]
    expected_keywords: List[str]
    expected_files: List[str]
    expected_fix_keywords: List[str]


SCENARIOS: List[FailureScenario] = [
    # CI failures (7 scenarios)
    FailureScenario(
        id="CI-01",
        category="ci",
        title="Pytest HTTP status assertion failure",
        context={
            "log": (
                "FAILED app/tests/test_auth_and_files.py::test_login_invalid_credentials\n"
                "app/tests/test_auth_and_files.py:45: in test_login_invalid_credentials\n"
                "    assert response.status_code == 200\n"
                "E   AssertionError: assert 401 == 200\n"
            ),
        },
        expected_keywords=["test_login_invalid_credentials", "AssertionError"],
        expected_files=["app/tests/test_auth_and_files.py"],
        expected_fix_keywords=["assertion", "expected"],
    ),
    FailureScenario(
        id="CI-02",
        category="ci",
        title="Missing module import error during test execution",
        context={
            "log": (
                "ERROR app/tests/test_auth_and_files.py\n"
                "app/models/models.py:4: in <module>\n"
                "    import cryptography\n"
                "E   ModuleNotFoundError: No module named 'cryptography'\n"
            ),
        },
        expected_keywords=["test_auth_and_files", "ModuleNotFoundError"],
        expected_files=["app/models/models.py"],
        expected_fix_keywords=["requirements.txt", "dependencies"],
    ),
    FailureScenario(
        id="CI-03",
        category="ci",
        title="Flake8 unused import violation",
        context={
            "log": (
                "app/app.py:6:1: F401 'sys' imported but unused\n"
                "1     F401 'sys' imported but unused\n"
                "flake8 exited with return code 1\n"
            ),
        },
        expected_keywords=["flake8", "style", "syntax"],
        expected_files=["app/app.py"],
        expected_fix_keywords=["PEP 8", "formatting"],
    ),
    FailureScenario(
        id="CI-04",
        category="ci",
        title="Database table missing in test fixture setup",
        context={
            "log": (
                "FAILED app/tests/test_auth_and_files.py::test_user_registration\n"
                "app/tests/test_auth_and_files.py:28: in test_user_registration\n"
                "    db.session.commit()\n"
                "E   sqlite3.OperationalError: no such table: users\n"
            ),
        },
        expected_keywords=["test_user_registration", "OperationalError"],
        expected_files=["app/tests/test_auth_and_files.py"],
        expected_fix_keywords=["migration", "database"],
    ),
    FailureScenario(
        id="CI-05",
        category="ci",
        title="Pytest timeout on file upload test",
        context={
            "log": (
                "FAILED app/tests/test_auth_and_files.py::test_file_upload_and_list\n"
                "app/tests/test_auth_and_files.py:82: in test_file_upload_and_list\n"
                "    response = client.post('/upload', data=data)\n"
                "E   Failed: Timeout >30.0s reached executing test\n"
            ),
        },
        expected_keywords=["test_file_upload_and_list", "Timeout"],
        expected_files=["app/tests/test_auth_and_files.py"],
        expected_fix_keywords=["assertion", "return"],
    ),
    FailureScenario(
        id="CI-06",
        category="ci",
        title="Type error when accessing missing dictionary key",
        context={
            "log": (
                "FAILED app/tests/test_auth_and_files.py::test_token_generation\n"
                "app/tests/test_auth_and_files.py:110: in test_token_generation\n"
                "    token = response.json['token']\n"
                "E   TypeError: 'NoneType' object is not subscriptable\n"
            ),
        },
        expected_keywords=["test_token_generation", "TypeError"],
        expected_files=["app/tests/test_auth_and_files.py"],
        expected_fix_keywords=["assertion", "return"],
    ),
    FailureScenario(
        id="CI-07",
        category="ci",
        title="Flake8 line length limit exceeded",
        context={
            "log": (
                "app/models/models.py:85:121: E501 line too long (128 > 120 characters)\n"
                "flake8 exited with error code 1\n"
            ),
        },
        expected_keywords=["flake8", "style", "syntax"],
        expected_files=["app/models/models.py"],
        expected_fix_keywords=["PEP 8", "formatting"],
    ),

    # Security vulnerabilities (7 scenarios)
    FailureScenario(
        id="SEC-01",
        category="security",
        title="Exposed AWS secret access key detected by Gitleaks",
        context={
            "findings": [{
                "scanner": "gitleaks",
                "finding_type": "secret",
                "severity": "high",
                "rule_id": "aws-access-token",
                "title": "Secret detected: aws-access-token",
                "file_path": ".env.example",
            }],
        },
        expected_keywords=["credential", "secret"],
        expected_files=[".env.example"],
        expected_fix_keywords=["revoke", "rotate"],
    ),
    FailureScenario(
        id="SEC-02",
        category="security",
        title="SQL injection via raw string formatting detected by Semgrep",
        context={
            "findings": [{
                "scanner": "semgrep",
                "finding_type": "sast",
                "severity": "high",
                "rule_id": "python.flask.security.injection.sql-injection",
                "title": "SQL injection via string formatting",
                "file_path": "app/models/models.py",
                "cwe": "CWE-89",
            }],
        },
        expected_keywords=["CWE-89", "SQL injection"],
        expected_files=["app/models/models.py"],
        expected_fix_keywords=["parameterized", "sanitize"],
    ),
    FailureScenario(
        id="SEC-03",
        category="security",
        title="Critical RCE vulnerability in Werkzeug reported by Trivy",
        context={
            "findings": [{
                "scanner": "trivy",
                "finding_type": "sca",
                "severity": "critical",
                "cve": "CVE-2024-12345",
                "title": "Remote code execution in Werkzeug < 3.0.1",
                "file_path": "app/requirements.txt",
            }],
        },
        expected_keywords=["CVE-2024-12345", "Werkzeug"],
        expected_files=["app/requirements.txt"],
        expected_fix_keywords=["Upgrade", "package"],
    ),
    FailureScenario(
        id="SEC-04",
        category="security",
        title="Kubernetes container image tag latest used in manifest (Checkov)",
        context={
            "findings": [{
                "scanner": "checkov",
                "finding_type": "iac",
                "severity": "medium",
                "rule_id": "CKV_K8S_43",
                "title": "Image should use a fixed tag, not latest",
                "file_path": "helm/secureshare/templates/flask-deployment.yaml",
            }],
        },
        expected_keywords=["checkov", "Image"],
        expected_files=["helm/secureshare/templates/flask-deployment.yaml"],
        expected_fix_keywords=["immutable", "digest"],
    ),
    FailureScenario(
        id="SEC-05",
        category="security",
        title="Generic Bearer token exposed in source code (Gitleaks)",
        context={
            "findings": [{
                "scanner": "gitleaks",
                "finding_type": "secret",
                "severity": "high",
                "rule_id": "generic-api-key",
                "title": "Secret detected: generic-api-key",
                "file_path": "app/app.py",
            }],
        },
        expected_keywords=["credential", "secret"],
        expected_files=["app/app.py"],
        expected_fix_keywords=["revoke", "rotate"],
    ),
    FailureScenario(
        id="SEC-06",
        category="security",
        title="Cross-Site Scripting (XSS) via unescaped template rendering (Semgrep)",
        context={
            "findings": [{
                "scanner": "semgrep",
                "finding_type": "sast",
                "severity": "medium",
                "rule_id": "python.flask.security.xss.direct-use-of-jinja2",
                "title": "Potential XSS via Jinja2 template rendering",
                "file_path": "app/templates/dashboard.html",
                "cwe": "CWE-79",
            }],
        },
        expected_keywords=["CWE-79", "XSS"],
        expected_files=["app/templates/dashboard.html"],
        expected_fix_keywords=["sanitize", "parameterized"],
    ),
    FailureScenario(
        id="SEC-07",
        category="security",
        title="Container running without read-only root filesystem (Checkov)",
        context={
            "findings": [{
                "scanner": "checkov",
                "finding_type": "iac",
                "severity": "low",
                "rule_id": "CKV_K8S_22",
                "title": "Use read-only filesystem for containers",
                "file_path": "helm/secureshare/templates/postgres-deployment.yaml",
            }],
        },
        expected_keywords=["checkov", "read-only"],
        expected_files=["helm/secureshare/templates/postgres-deployment.yaml"],
        expected_fix_keywords=["review", "guidelines"],
    ),

    # Deployment failures (6 scenarios)
    FailureScenario(
        id="DEP-01",
        category="deployment",
        title="PostgreSQL connection refused causing CrashLoopBackOff",
        context={
            "events": [{"reason": "CrashLoopBackOff", "message": "Back-off restarting failed container"}],
            "pod_log": "psycopg2.OperationalError: connection to server at 'postgres-service' failed: Connection refused",
            "exit_code": 1,
        },
        expected_keywords=["PostgreSQL", "database"],
        expected_files=["helm/secureshare/values.yaml"],
        expected_fix_keywords=["DATABASE_URL", "PostgreSQL"],
    ),
    FailureScenario(
        id="DEP-02",
        category="deployment",
        title="Container OOMKilled exceeding pod memory limit",
        context={
            "events": [{"reason": "OOMKilled", "message": "Container exceeded 256Mi memory limit"}],
            "pod_log": "Killed",
            "exit_code": 137,
        },
        expected_keywords=["memory", "OOMKilled"],
        expected_files=["helm/secureshare/values.yaml"],
        expected_fix_keywords=["memory", "resources"],
    ),
    FailureScenario(
        id="DEP-03",
        category="deployment",
        title="Invalid image repository tag resulting in ImagePullBackOff",
        context={
            "events": [{
                "reason": "ImagePullBackOff",
                "message": "Failed to pull image ghcr.io/amenkhelil/pipelineguard-app:nonexistent-tag",
            }],
        },
        expected_keywords=["image", "pull"],
        expected_files=["helm/secureshare/values.yaml"],
        expected_fix_keywords=["image repository", "tag"],
    ),
    FailureScenario(
        id="DEP-04",
        category="deployment",
        title="PersistentVolumeClaim not found causing mount failure",
        context={
            "events": [{
                "reason": "FailedMount",
                "message": "MountVolume.SetUp failed for volume 'postgres-data': persistentvolumeclaim not found",
            }],
        },
        expected_keywords=["Volume", "failure"],
        expected_files=["helm/secureshare/values.yaml"],
        expected_fix_keywords=["PVC", "ConfigMap"],
    ),
    FailureScenario(
        id="DEP-05",
        category="deployment",
        title="Liveness probe timeout on application health check endpoint",
        context={
            "events": [{
                "reason": "Unhealthy",
                "message": "Liveness probe failed: HTTP probe returned status 500 for /health",
            }],
            "pod_log": "500 Internal Server Error: Database initialization failed",
        },
        expected_keywords=["readiness", "health"],
        expected_files=["helm/secureshare/values.yaml"],
        expected_fix_keywords=["/health", "probe"],
    ),
    FailureScenario(
        id="DEP-06",
        category="deployment",
        title="Generic container crash on startup with non-zero exit code",
        context={
            "events": [{"reason": "CrashLoopBackOff", "message": "Container failed with exit code 1"}],
            "pod_log": "Traceback (most recent call last):\n  File 'app.py', line 12, in <module>\n    raise RuntimeError('Configuration missing')",
            "exit_code": 1,
        },
        expected_keywords=["CrashLoopBackOff", "crashed"],
        expected_files=["helm/secureshare/values.yaml"],
        expected_fix_keywords=["logs", "entrypoint"],
    ),
]


def load_scenarios(path: str) -> List[FailureScenario]:
    """Load an independently maintained scenario set from JSON."""
    records = json.loads(Path(path).read_text(encoding="utf-8"))
    return [FailureScenario(**record) for record in records]


def load_external_scenarios(path: str = "", url: str = "") -> List[FailureScenario]:
    """Load holdout data from outside the repository and fail explicitly if absent."""
    source_path = path or os.getenv("EVALUATION_HOLDOUT_PATH", "")
    source_url = url or os.getenv("EVALUATION_HOLDOUT_URL", "")
    if source_path:
        scenarios = load_scenarios(source_path)
    elif source_url:
        with urllib.request.urlopen(source_url, timeout=15) as response:
            records = json.loads(response.read().decode("utf-8"))
        scenarios = [FailureScenario(**record) for record in records]
    else:
        raise RuntimeError(
            "External holdout is required. Set EVALUATION_HOLDOUT_PATH or "
            "EVALUATION_HOLDOUT_URL; no repository copy is used."
        )
    if not scenarios:
        raise ValueError("External holdout must contain at least one scenario.")
    return scenarios


_holdout_path = os.getenv(
    "EVALUATION_HOLDOUT_PATH",
    str(Path(__file__).with_name("holdout.json")),
)
HOLDOUT_SCENARIOS = load_scenarios(_holdout_path)
