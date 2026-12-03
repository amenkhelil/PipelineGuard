# PipelineGuard

Reusable DevSecOps workflows and automated failure triage for CI/CD pipelines.

[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/)
[![Pipeline](https://github.com/amenkhelil/PipelineGuard/actions/workflows/pipeline.yml/badge.svg)](https://github.com/amenkhelil/PipelineGuard/actions/workflows/pipeline.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

PipelineGuard is a collection of reusable GitHub Actions workflows paired with a lightweight failure triage engine. It standardizes continuous integration, multi-scanner security analysis, and Kubernetes deployments across repositories, and automatically investigates pipeline failures to pinpoint the root cause, affected files, and recommended fixes directly in GitHub Actions summaries.

---

## Overview

In modern CI/CD, developers and platform engineers face two recurring operational challenges:
- **Scattered security findings:** Running multiple scanners (Gitleaks, Semgrep, Trivy, Checkov) produces distinct reports in different formats (SARIF, JSON) with overlapping alerts and inconsistent severity tags.
- **Opaque pipeline failures:** When a test suite or a Kubernetes deployment fails, engineers often have to dig through thousands of lines of raw runner logs to determine what broke.

PipelineGuard addresses both issues:
1. **Normalizes and deduplicates findings:** Ingests scan outputs into a unified data structure, hashes key attributes with SHA-256 to remove duplicate alerts, and persists them into a queryable SQLite database.
2. **Automates failure triage:** When a CI job, security check, or Kubernetes rollout fails, a specialized triage agent inspects the logs or database records, extracts the root cause and source file locations, and formats a remediation suggestion under human approval.
3. **Reusable across repositories:** Workflows are written with GitHub Actions `workflow_call`, meaning any repository can adopt the complete pipeline by referencing it with minimal configuration.

---

## Architecture

1. **Reusable CI/Security/Deploy Workflows (`.github/workflows/`, `helm/`):**
   - Lint, Pytest coverage, and optional SonarCloud gate (`reusable-ci.yml`)
   - Multi-scanner security analysis (`Gitleaks`, `Semgrep`, `Trivy`, `Checkov`) (`reusable-security.yml`)
   - Helm packaging validation, ephemeral `kind` rollout, and OWASP ZAP DAST (`reusable-deploy.yml`)
2. **Findings Normalizer (`normalizer/`):**
   - Ingests SARIF and Gitleaks JSON reports, redacts secrets, deduplicates via SHA-256 fingerprints, and writes to SQLite WAL.
3. **Failure Triage Engine (`agents/`):**
   - Orchestrates three read-only domain agents (`ci`, `security`, `deployment`) using local Ollama (`qwen2.5-coder:3b`) with deterministic fallback.
   - Persists diagnoses in SQLite (`TRIAGE_DB_PATH`) or PostgreSQL (`TRIAGE_DATABASE_URL`) under a human-approval state machine (`PENDING_APPROVAL` -> `APPROVED` / `REJECTED`).
   - Publishes summaries into `$GITHUB_STEP_SUMMARY` and PR comments via `triage-approval.yml`, alongside a local `/review` HTTP interface.

---

## Separation of Concerns: PipelineGuard vs Target Workload (`app/`)

This repository contains both the tooling framework and a target sample application:
- **`app/` (SecureShare):** A Python/Flask file-sharing microservice backed by PostgreSQL. It acts as the workload under test, providing real application code, dependencies, and Kubernetes manifests for the pipelines to analyze.
- **Root framework directories (`.github/`, `normalizer/`, `agents/`, `helm/`, `evaluation/`):** The actual PipelineGuard reusable components.

In a multi-repo setup, the framework workflows are called remotely from client repositories, while `app/` demonstrates local execution and end-to-end testing.

---

## Quickstart

### Prerequisites
- Python 3.11+
- Git

### Setup
```bash
git clone https://github.com/amenkhelil/PipelineGuard.git
cd PipelineGuard
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r app/requirements-dev.txt
pip install -r agents/requirements.txt
```

### Running Tests
```bash
pytest app/tests normalizer/tests agents/tests evaluation/tests -v
```

### Running Linter
```bash
flake8 app/app.py app/models app/tests normalizer agents evaluation demo.py --max-line-length=120 --extend-ignore=E501,W503
```

### Running the Triage Demo
```bash
python demo.py
```

### Running the Evaluation Benchmark
```bash
python -m evaluation.runner
```

### Local End-to-End Validation with Docker and PostgreSQL

Run these steps from the repository root to validate PostgreSQL persistence and container builds locally:

1. Start Docker Desktop, then verify the tools:

```powershell
docker info
docker compose version
kubectl version --client
```

2. Start the real PostgreSQL backend and wait until it is healthy:

```powershell
docker compose -f docker-compose.postgres.yml up -d
docker compose -f docker-compose.postgres.yml ps
```

3. Run the complete test suite against PostgreSQL:

```powershell
$env:TRIAGE_DATABASE_URL = "postgresql://pipelineguard:pipelineguard@localhost:55432/pipelineguard"
.\.venv\Scripts\python.exe -m pytest agents/tests normalizer/tests evaluation/tests app/tests -q
.\.venv\Scripts\flake8.exe app\app.py app\models app\tests normalizer agents evaluation demo.py --max-line-length=120 --extend-ignore=E501,W503
```

Expected result: all tests pass, including the PostgreSQL persistence and concurrency
tests, and Flake8 reports no errors.

4. Run both evaluation gates:

```powershell
.\.venv\Scripts\python.exe -m evaluation.runner --dataset controlled --min-complete-success 100
.\.venv\Scripts\python.exe -m evaluation.runner --dataset holdout --min-complete-success 100
```

5. Start the agent API with PostgreSQL and exercise the approval flow:

```powershell
$env:AGENT_API_TOKEN = "change-this-for-local-use"
$env:TRIAGE_DATABASE_URL = "postgresql://pipelineguard:pipelineguard@localhost:55432/pipelineguard"
.\.venv\Scripts\python.exe -m agents api --host 127.0.0.1 --port 8080
```

In another terminal, open `http://127.0.0.1:8080/review`. The expected checks are
`/health` = HTTP 200, `/ready` = HTTP 200, a visible review queue, and successful
approve/reject transitions. Stop the API with `Ctrl+C`.

6. Build and run the SecureShare workload with its own PostgreSQL container:

```powershell
docker compose -f app\docker-compose.yml up -d --build
docker compose -f app\docker-compose.yml ps
curl.exe http://127.0.0.1:5000/health
```

The expected response is `{"status":"healthy","service":"secureshare"}`. Open
`http://127.0.0.1:5000/register`, create a test account, log in, and verify that
the dashboard is displayed. The application database URL uses the installed
`psycopg2` driver explicitly.

7. Validate Kubernetes manifests against a reachable cluster:

```powershell
kubectl apply -f app\k8s\namespace.yaml
kubectl apply --dry-run=server -f app\k8s\
kubectl delete namespace secure-share --wait=false
```

This validates the manifests and their references without deploying the sample
workload; create the `app-secret` Secret out of band from `app/k8s/secret.yaml.example`
before deploying. A real deployment additionally requires `helm`, a cluster image loading
strategy, and the registry image configured by the deployment workflow.

8. Clean up local test services:

```powershell
docker compose -f app\docker-compose.yml down
docker compose -f docker-compose.postgres.yml down
```

The external holdout dataset, GitHub Actions scanners, Helm deployment, and ZAP
scan must be executed in their intended CI environment. They are not silently
represented as locally validated by this procedure.

---

## Using the Reusable Workflows

To use PipelineGuard in another repository, reference the reusable workflows in `.github/workflows/`:

```yaml
# .github/workflows/delivery.yml in any client repository
name: "Delivery Pipeline"

on:
  push:
    branches: ["main"]

jobs:
  ci:
    name: "Continuous Integration"
    uses: amenkhelil/PipelineGuard/.github/workflows/reusable-ci.yml@main
    with:
      python-version: "3.11"
      working-directory: "app"
      run-sonar: true
    secrets: inherit

  security:
    name: "DevSecOps Security Gate"
    needs: [ci]
    uses: amenkhelil/PipelineGuard/.github/workflows/reusable-security.yml@main
    with:
      target-directory: "app"
      fail-on-secrets: true

  deploy:
    name: "Kubernetes Rollout & DAST"
    needs: [security]
    uses: amenkhelil/PipelineGuard/.github/workflows/reusable-deploy.yml@main
    with:
      chart-path: "helm/secureshare"
      run-dast: true
```

For the complete pipeline, call `reusable-pipeline.yml`; it chains CI, security scanning, Kubernetes deployment, DAST, and failure triage:

```yaml
name: PipelineGuard

on: [push, pull_request]

jobs:
  pipelineguard:
    uses: amenkhelil/PipelineGuard/.github/workflows/reusable-pipeline.yml@main
    with:
      image-name: ghcr.io/your-org/your-app
      working-directory: app
      lint-paths: app.py models/ tests/
      target-directory: app
      k8s-directory: app/k8s
      chart-path: helm/your-app
      app-directory: app
      namespace: secure-share
      release-name: secureshare
      service-name: secureshare-flask
      run-sonar: false
    secrets: inherit
```

The local review interface is started independently from the framework root:

```powershell
$env:AGENT_API_TOKEN = "change-this-for-local-use"
.\.venv\Scripts\python.exe -m agents api --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080/review`, enter the same token, and review pending diagnoses. The interface uses the same API, persistence and audit mechanisms as the CI workflow.

---

## Components

### 1. Reusable Workflows (`.github/workflows/`)
- `reusable-ci.yml`: Runs PEP 8 linting with Flake8, executes Pytest with XML coverage reports, and uploads metrics to SonarCloud.
- `reusable-security.yml`: Runs Gitleaks (secret detection), Semgrep (SAST), Trivy (SCA/dependencies), and Checkov (IaC/manifests), then consolidates findings.
- `reusable-deploy.yml`: Lints the supplied Helm chart, builds the supplied application image, deploys to an ephemeral kind cluster, and runs an OWASP ZAP baseline DAST scan.
- `reusable-pipeline.yml`: Composes CI, security, deployment, DAST, and failure triage for a consuming repository. It does not keep the local review UI running on GitHub runners; `/review` is started separately where a persistent process is available.
- `.github/workflows/pipeline.yml`: The main coordinator workflow running the full pipeline on push or PR, triggering automated triage if any step fails.

### 2. Findings Normalizer (`normalizer/`)
Parses multiple tool outputs into a standard `Finding` schema:
- Extracts rule IDs, descriptions, CWEs, and CVEs from SARIF (Semgrep, Trivy, Checkov).
- Extracts and redacts secrets from Gitleaks JSON reports.
- Computes a deterministic SHA-256 fingerprint for deduplication.
- Persists normalized findings into SQLite using WAL mode (`PRAGMA journal_mode=WAL`) for concurrent access.

CLI usage:
```bash
python -m normalizer.cli --reports-dir normalizer/tests/fixtures --db findings.db --export-json findings.json
```

### 3. Triage Engine (`agents/`)
Specialized diagnostic agents coordinated by an orchestrator:
- **CI Failure Agent:** Parses Pytest traces and linter outputs using regular expressions to isolate the failing test, error summary, and file location.
- **Vulnerability Agent:** Queries the normalized findings database to prioritize high/critical findings and suggest remediations.
- **Deployment Agent:** Analyzes Kubernetes pod events (`CrashLoopBackOff`, `ImagePullBackOff`, `OOMKilled`) and container logs to diagnose startup crashes.

The orchestrator operates with a **Human-in-the-Loop** state machine: every diagnosis starts in `PENDING_APPROVAL` status, is persisted in SQLite (`TRIAGE_DB_PATH`), and requires explicit confirmation before its remediation is published. Pending records are exported as CI artifacts for review.

The REST API requires `Authorization: Bearer <AGENT_API_TOKEN>` for triage and approval operations. Approval and rejection transitions are recorded in the SQLite audit table.

The main workflow also runs framework validation independently of the sample application: it executes the full framework test suite against a PostgreSQL service and enforces the controlled benchmark threshold. An external holdout gate is enabled when the `PIPELINEGUARD_HOLDOUT_URL` repository secret is configured.

Health endpoints are separated: `/health` checks process liveness, while `/ready` verifies that the configured triage database is reachable.

Open `/review` on the agent service for the local PipelineGuard control center. It displays service readiness, the reusable framework capabilities, and the human-review queue. It asks for `AGENT_API_TOKEN` in the browser and uses the authenticated API to approve or reject pending records. The token is kept only in the browser session.

For multi-runner deployments, set `TRIAGE_DATABASE_URL=postgresql://...` and install [agents/requirements.txt](agents/requirements.txt). SQLite remains the default for local development and tests.

For GitHub Actions, `PipelineGuard Triage Approval` (`triage-approval.yml`) supports both local `workflow_dispatch` and external `workflow_call`; it downloads the pending artifact from a failed run, syncs the decision when `TRIAGE_DATABASE_URL` is configured, and publishes a summary only after explicit review. Evaluation outputs are versioned with a dataset identifier and report complete-success and P95 latency metrics.

Inference uses local Ollama (`qwen2.5-coder:3b`) when running, and falls back to deterministic rule-based heuristics if the service is unreachable. The CI triage workflow collects failed job logs through the GitHub CLI instead of using a generic failure message.

CLI usage:
```bash
python -m agents.cli --category ci --input "FAILED app/tests/test_auth_and_files.py::test_login\nE AssertionError: assert 401 == 200"
```

### 4. Cloud-Native Packaging (`helm/secureshare/`)
Reference Helm v3 chart for the SecureShare workload, used to demonstrate:
- Flask application deployment and ClusterIP service
- PostgreSQL database deployment, service, and PVC
- Ingress rules, ConfigMaps, and Secrets
- Resource requests/limits and liveness/readiness HTTP probes

---

## Triage Benchmark & Evaluation

The triage engine is evaluated against controlled scenarios and a separate JSON holdout set (`python -m evaluation.runner --dataset holdout`). For an independent evaluation, use `--dataset external` with `EVALUATION_HOLDOUT_PATH` or `EVALUATION_HOLDOUT_URL`; external mode fails explicitly when neither is configured and never falls back to a repository dataset.

```powershell
$env:EVALUATION_HOLDOUT_PATH = "C:\secure-evaluation-data\pipelineguard\holdout-v2.json"
.\.venv\Scripts\python.exe -m evaluation.runner --dataset external
```

Use `--min-complete-success` in CI to turn evaluation into an explicit quality gate:

```powershell
.\.venv\Scripts\python.exe -m evaluation.runner `
  --dataset external --min-complete-success 80
```
- **7 CI failure scenarios:** Test assertion errors, missing dependencies, linter errors, syntax errors.
- **7 Security finding scenarios:** Exposed GitHub tokens, AWS keys, SQL injection patterns, critical CVEs, insecure Kubernetes capabilities.
- **6 Deployment failure scenarios:** Database connection refused, OOMKilled containers, missing images, unbound PVCs, failing health probes.

Each scenario checks three criteria: root cause accuracy, file identification, and actionable remediation.

| Category | Scenarios | Root Cause Accuracy | File Identification | Remediation Actionability | Avg Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| CI Failures | 7 | 100.0% (7/7) | 100.0% (7/7) | 100.0% (7/7) | ~11.3 ms |
| Security Findings | 7 | 100.0% (7/7) | 100.0% (7/7) | 100.0% (7/7) | ~10.6 ms |
| Deployment Failures | 6 | 100.0% (6/6) | 100.0% (6/6) | 100.0% (6/6) | ~14.6 ms |
| **Total** | **20** | **100.0% (20/20)** | **100.0% (20/20)** | **100.0% (20/20)** | **Avg 12.0 ms / P95 16.9 ms** |

*The default CI benchmark evaluates deterministic fallback heuristics (`--provider fallback`); pass `--provider ollama` to benchmark a live local Ollama server.*

---

## DevSecOps Scanner Matrix

| Scanner | Target Domain | Input Format | Output Format | Failure Policy |
| :--- | :--- | :--- | :--- | :--- |
| Gitleaks | Hardcoded secrets, API keys, tokens | Git commit history | JSON | Hard block on leak (`fail-on-secrets: true`) |
| Semgrep | Static Application Security Testing (SAST) | Python application code | SARIF | Configurable threshold (`fail-on-sast`) |
| Trivy | Software Composition Analysis (SCA) | Installed packages & dependencies | SARIF | Advisory / Block on CRITICAL (`fail-on-sca`) |
| Checkov | Infrastructure as Code (IaC) | Helm chart & Kubernetes manifests | SARIF | Advisory (`fail-on-iac`) |
| OWASP ZAP | Dynamic Application Security Testing (DAST) | Live deployed HTTP endpoint | HTML / JSON | Baseline security scan |

---

## Design Principles & Safety Guardrails

- **Read-only tools:** Triage agents only inspect logs, database records, and event structures. They cannot execute arbitrary shell commands or modify source files directly.
- **Human approval required:** Diagnostic recommendations remain in `PENDING_APPROVAL` until explicitly approved or rejected.
- **Deterministic fallback:** Inference runs locally against Ollama when available and falls back to deterministic rules when offline.
- **Secret redaction:** Gitleaks parsing and context sanitization redact credentials before writing to storage or prompts.
- **Untrusted context handling:** Logs and scanner outputs are size-bounded and passed as untrusted data to local inference.
- **Minimal dependencies:** The core triage, normalizer, evaluation, and HTTP review modules use the Python standard library, with `psycopg2-binary` optional for PostgreSQL.

---

## Roadmap

- Automated Pull Request generation with proposed fixes upon human approval.
- Small Language Model (1.5B-3B) fine-tuning on CI/CD logs and SARIF datasets.
- Webhook notifications for Slack and Microsoft Teams.

---

## Author

**Amenallah Khelil**  
Telecommunications Engineering Student specializing in Networks & Cloud Infrastructure at ENET'Com.  
GitHub: [@amenkhelil](https://github.com/amenkhelil) | LinkedIn: [amenallah-khelil](https://www.linkedin.com/in/amenallah-khelil)

---

## License

This project is licensed under the MIT License.
