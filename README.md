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

1. **Reusable CI/Security/Deploy Workflows (`.github/workflows/`):**
   - Stack-flexible CI runner (`reusable-ci.yml`): supports Python (`flake8`/`pytest` with XML coverage) or custom Node/Go/build toolchains via `setup-python`, `install-command`, `lint-command`, and `test-command`, plus optional SonarCloud scan.
   - Multi-scanner security gate (`reusable-security.yml`): runs Gitleaks (secret detection), Semgrep (SAST with configurable `--config` rules), Trivy (SCA/dependencies), and optional Checkov (IaC/Kubernetes manifests when `k8s-directory` is provided).
   - Helm & Kubernetes deployment validation (`reusable-deploy.yml`): lints a consumer Helm chart, builds its container image, deploys to an ephemeral `kind` cluster, captures Kubernetes events and pod logs (`k8s-diagnostics.json`) on failure, and optionally runs an OWASP ZAP baseline DAST scan.
   - End-to-end composer (`reusable-pipeline.yml`): chains CI, security scanning, optional Kubernetes deployment (`deploy-enabled`), and automated failure triage across all stages.
2. **Findings Normalizer (`normalizer/`):**
   - Ingests SARIF and Gitleaks JSON reports, redacts secrets, deduplicates via SHA-256 fingerprints, and writes to SQLite WAL.
3. **Failure Triage Engine (`agents/`):**
   - Orchestrates three read-only domain agents (`ci`, `security`, `deployment`) using local Ollama (`qwen2.5-coder:3b`) with deterministic multi-stack fallback.
   - Persists diagnoses and optional `proposed_patch` snippets in SQLite (`TRIAGE_DB_PATH`) or PostgreSQL (`TRIAGE_DATABASE_URL`) under a human-approval state machine (`PENDING_APPROVAL` -> `APPROVED` / `REJECTED`).
   - Publishes summaries into `$GITHUB_STEP_SUMMARY` and PR comments via `triage-approval.yml` (revealing remediations and proposed patches only after explicit approval), alongside a local `/review` HTTP interface.

---

## Standalone Repository Scope

PipelineGuard is packaged strictly as a reusable CI/CD and triage framework:
- Framework modules live in `.github/workflows/`, `normalizer/`, `agents/`, and `evaluation/`.
- Consumer applications live in their own repositories and call a pinned PipelineGuard workflow ref; they supply their own Dockerfile, dependencies, and Helm chart or Kubernetes manifests via workflow inputs.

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
pip install -r requirements-dev.txt
```

### Running Tests
```bash
pytest normalizer/tests agents/tests evaluation/tests -v
```

### Running Linter
```bash
flake8 normalizer agents evaluation demo.py --max-line-length=120 --extend-ignore=E501,W503
```

### Running the Triage Demo
```bash
python demo.py
```

### Running the Evaluation Benchmark
```bash
python -m evaluation.runner
```

### Local Validation with PostgreSQL

Run these steps from the repository root to validate PostgreSQL persistence and benchmark gates locally:

1. Start Docker Desktop, then start PostgreSQL:

```powershell
docker compose -f docker-compose.postgres.yml up -d
docker compose -f docker-compose.postgres.yml ps
```

2. Run the complete framework test suite and linter against PostgreSQL:

```powershell
$env:TRIAGE_DATABASE_URL = "postgresql://pipelineguard:pipelineguard@localhost:55432/pipelineguard"
.\.venv\Scripts\pip.exe install -r agents/requirements.txt
.\.venv\Scripts\python.exe -m pytest normalizer/tests agents/tests evaluation/tests -q
.\.venv\Scripts\flake8.exe normalizer agents evaluation demo.py --max-line-length=120 --extend-ignore=E501,W503
```

3. Run both evaluation gates:

```powershell
.\.venv\Scripts\python.exe -m evaluation.runner --dataset controlled --min-complete-success 100
.\.venv\Scripts\python.exe -m evaluation.runner --dataset holdout --min-complete-success 100
```

4. Start the agent API with PostgreSQL and exercise the approval flow:

```powershell
$env:AGENT_API_TOKEN = "change-this-for-local-use"
$env:TRIAGE_DATABASE_URL = "postgresql://pipelineguard:pipelineguard@localhost:55432/pipelineguard"
.\.venv\Scripts\python.exe -m agents api --host 127.0.0.1 --port 8080
```

In another terminal, open `http://127.0.0.1:8080/review`. The expected checks are
`/health` = HTTP 200, `/ready` = HTTP 200, a visible review queue showing root cause,
fix, and any proposed patch, and successful approve/reject transitions. Stop the API with `Ctrl+C`.

5. Clean up local PostgreSQL:

```powershell
docker compose -f docker-compose.postgres.yml down
```

---

## Using the Reusable Workflows

To use PipelineGuard from any external repository, call `.github/workflows/reusable-pipeline.yml` or wire individual reusable workflows directly.
Replace `RELEASE_REF` below with a published version tag or the full commit SHA. Do not use the mutable `main` branch for production consumers; pass the same ref as `framework-ref` where that input is required.

### Example: Python/Helm Consumer Repository (`reusable-pipeline.yml`)

```yaml
# .github/workflows/ci-cd.yml in any external repository
name: PipelineGuard

on: [push, pull_request]

jobs:
  pipelineguard:
    permissions:
      actions: read
      contents: read
      pull-requests: read
      security-events: write
    uses: amenkhelil/PipelineGuard/.github/workflows/reusable-pipeline.yml@RELEASE_REF
    with:
      framework-ref: RELEASE_REF
      working-directory: "."
      install-command: "pip install -r requirements-dev.txt"
      lint-paths: "src/ tests/"
      test-path: "tests/"
      target-directory: "."
      k8s-directory: "k8s"
      semgrep-configs: "p/owasp-top-ten"
      deploy-enabled: true
      chart-path: "helm/my-app"
      app-directory: "."
      namespace: "my-app-ci"
      release-name: "my-app"
      service-name: "my-app-web"
      image-name: "ghcr.io/your-org/your-app"
      service-port: "8080"
      health-path: "/health"
      llm-allow-cloud: false
    secrets:
      SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
      TRIAGE_DATABASE_URL: ${{ secrets.TRIAGE_DATABASE_URL }}
      HELM_SET_OVERRIDES: ${{ secrets.HELM_SET_OVERRIDES }}
      GITLEAKS_LICENSE: ${{ secrets.GITLEAKS_LICENSE }}
      GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
      GROQ_API_KEY: ${{ secrets.GROQ_API_KEY }}
      OPENROUTER_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}
```

If a Helm chart needs custom `--set` flags (for example temporary test database credentials in CI), pass them via the `HELM_SET_OVERRIDES` secret as newline-separated `key=value` entries rather than embedding secrets inside workflows.
For organization repositories, configure the optional `GITLEAKS_LICENSE` secret; personal repositories do not require it. Deployment is opt-in and requires `image-name` when `deploy-enabled: true`.

By default, leaked secrets and high/critical SAST, SCA, and IaC findings fail the pipeline. Medium and lower findings remain in the normalized report and scanner artifacts. Set the corresponding `fail-on-*` input to `false` to make that scanner category advisory.

To enable cloud LLM fallback inside GitHub Actions (when local Ollama is absent), set `llm-allow-cloud: true` and provide an API key or GitHub Models token. Cloud inference is disabled unless this setting is explicitly enabled, even when a cloud provider is selected directly.

### Example: Non-Python Consumer Repository (`reusable-ci.yml`)

Set `setup-python: false` and pass custom build, lint, and test commands for Node.js, Go, or other toolchains:

```yaml
jobs:
  ci:
    uses: amenkhelil/PipelineGuard/.github/workflows/reusable-ci.yml@RELEASE_REF
    with:
      setup-python: false
      working-directory: "."
      install-command: "npm ci"
      lint-command: "npm run lint"
      test-command: "npm test"
      coverage-file: "coverage/cobertura-coverage.xml"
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
- `reusable-ci.yml`: Runs configurable install, lint, and test commands (defaulting to Python `flake8` and `pytest`, or custom Node/Go toolchains when `setup-python: false`) and optional SonarCloud analysis.
- `reusable-security.yml`: Runs Gitleaks (secret detection), Semgrep (SAST with configurable `--config` rules), Trivy (SCA/dependencies), and conditional Checkov (IaC/manifests when `k8s-directory` is set), then consolidates findings.
- `reusable-deploy.yml`: Lints the supplied Helm chart, builds the container image, deploys to an ephemeral `kind` cluster, captures Kubernetes events and pod logs (`k8s-diagnostics.json`) on failure, and optionally runs an OWASP ZAP baseline DAST scan.
- `reusable-pipeline.yml`: Composes CI, security, optional deployment/DAST (`deploy-enabled`), and failure triage for any consuming repository, forwarding failed runner logs, normalized security findings, or Kubernetes diagnostics to `agents.cli`.
- `.github/workflows/pipeline.yml`: Validates PipelineGuard itself on push or PR (testing `normalizer`, `agents`, and `evaluation` with PostgreSQL, enforcing the controlled benchmark threshold, and self-scanning with `reusable-security.yml`).

### 2. Findings Normalizer (`normalizer/`)
Parses multiple tool outputs into a standard `Finding` schema:
- Extracts rule IDs, descriptions, CWEs, and CVEs from SARIF (Semgrep, Trivy, Checkov).
- Parses Gitleaks JSON and redacted SARIF reports.
- Computes a deterministic SHA-256 fingerprint for deduplication.
- Persists normalized findings into SQLite using WAL mode (`PRAGMA journal_mode=WAL`) for concurrent access.
- Writes an empty findings export when no scanner reports are available, while invalid reports fail normalization instead of appearing clean.

CLI usage:
```bash
python -m normalizer.cli --reports-dir normalizer/tests/fixtures --db findings.db --export-json findings.json
```

### 3. Triage Engine (`agents/`)
Specialized diagnostic agents coordinated by an orchestrator:
- **CI Failure Agent:** Parses Pytest, Node/TypeScript (Jest, Vitest, ESLint, `tsc`), Go (`go test`), Ruff/Flake8, and Docker build logs to isolate failing targets, root causes, file locations, and proposed fix snippets.
- **Vulnerability Agent:** Queries the normalized findings database (or raw scanner failure logs) to prioritize critical/high findings and suggest remediations and proposed patch snippets.
- **Deployment Agent:** Analyzes Kubernetes pod events (`CrashLoopBackOff`, `ImagePullBackOff`, `OOMKilled`, `FailedMount`) and container logs (plus supplied `chart_path`) to diagnose rollout failures.

The orchestrator operates with a **Human-in-the-Loop** state machine: every diagnosis starts in `PENDING_APPROVAL` status, is persisted in SQLite (`TRIAGE_DB_PATH`), and requires explicit confirmation before its remediation is published. Pending records are exported as CI artifacts for review.
Each result retains its source workflow `run_id` so it can be traced back to the pipeline that produced it.

The REST API requires `Authorization: Bearer <AGENT_API_TOKEN>` for triage and approval operations. Approval and rejection transitions are recorded in the configured store's audit table as generic `api-user` or `mcp-client` actors; neither the shared token nor MCP stdio identifies individual reviewers. The API binds to loopback by default. Keep it there for local use; remote access requires a TLS and identity-aware proxy.

The main workflow validates the framework itself independently of any external workload: it executes the framework test suite against a PostgreSQL service, enforces the controlled benchmark threshold, and runs `reusable-security.yml` against this repository in parallel with tests. It does not exercise consumer-specific Helm deployment or DAST; consumers should run those opt-in jobs against their own chart before relying on them. An external holdout gate is enabled when the `PIPELINEGUARD_HOLDOUT_URL` repository secret is configured. Scanner report artifacts are checked for completeness. Gitleaks' redacted SARIF output is uploaded instead of its raw report.

Health endpoints are separated: `/health` checks process liveness, while `/ready` verifies that the configured triage database is reachable.

Open `/review` on the agent service for the local PipelineGuard control center. It displays service readiness, the reusable framework capabilities, and the human-review queue. It asks for `AGENT_API_TOKEN` in the browser and uses the authenticated API to approve or reject pending records. The token is kept only in the browser session.

For multi-runner deployments, set `TRIAGE_DATABASE_URL=postgresql://...` and install [agents/requirements.txt](agents/requirements.txt). SQLite remains the default for local development and tests.

For GitHub Actions, `PipelineGuard Triage Approval` (`triage-approval.yml`) supports both local `workflow_dispatch` and external `workflow_call`; manual dispatch uses the workflow's exact commit, while callers must provide a pinned `framework-ref`. It downloads the pending artifact from a failed run, syncs the decision when `TRIAGE_DATABASE_URL` is configured, and publishes a summary only after explicit review. Evaluation outputs are versioned with a dataset identifier and report complete-success and P95 latency metrics.

Inference uses a configurable multi-LLM cascade (`ollama` local first -> `github` Models -> `groq` -> `gemini` -> `openrouter` -> deterministic rule fallback) with common credential patterns redacted before outbound requests and explicit `provider_used` tracking on every result. The displayed heuristic score is a rule-assigned indicator, not a calibrated probability. This redaction is not a complete DLP guarantee; review diagnostic content before enabling cloud inference. Failure triage uses uploaded step logs when available and otherwise retrieves readable logs for failed jobs with the GitHub CLI; missing logs stop triage with an explicit error.

PipelineGuard also exposes a dependency-free stdio **MCP (Model Context Protocol)** server so AI coding tools can inspect pending triages, query `findings.db`, or approve diagnoses from the workspace:

```bash
python -m agents mcp
```

CLI usage:
```bash
python -m agents.cli --category ci --input "FAILED tests/test_auth.py::test_login\nE AssertionError: assert 401 == 200"
```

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

| Category | Scenarios |
| :--- | :---: |
| CI failures | 7 |
| Security findings | 7 |
| Deployment failures | 6 |
| **Total controlled scenarios** | **20** |

The current deterministic baseline matches all expected keywords in this controlled set.
This is a regression check, not a claim of real-world diagnostic accuracy: scoring uses
keyword matches and the dataset is small. The runner prints latency for each execution;
those values depend on the machine and provider.

The controlled cases use synthetic consumer-repository paths; they do not depend on a sample application being present in this framework repository. Empty findings without an explicit completed-scan signal are reported as unknown, not as a clean scan.

---

## DevSecOps Scanner Matrix

| Scanner | Target Domain | Input Format | Output Format | Failure Policy |
| :--- | :--- | :--- | :--- | :--- |
| Gitleaks | Hardcoded secrets, API keys, tokens | Git commit history | Redacted SARIF | Hard block on leak (`fail-on-secrets: true`) |
| Semgrep | Static Application Security Testing (SAST) | Source code (configurable rulesets) | SARIF | Block high/critical; report lower (`fail-on-sast`) |
| Trivy | Software Composition Analysis (SCA) | Packages, lockfiles & dependencies | SARIF | Block high/critical; report lower (`fail-on-sca`) |
| Checkov | Infrastructure as Code (IaC) | Optional Kubernetes/Helm path (`k8s-directory`) | SARIF | Block high/critical; report lower (`fail-on-iac`) |
| OWASP ZAP | Dynamic Application Security Testing (DAST) | Live deployed HTTP endpoint | HTML / JSON | Baseline security scan |

---

## Design Principles & Safety Guardrails

- **Read-only tools:** Triage agents only inspect logs, database records, and event structures. They cannot execute arbitrary shell commands or modify source files directly.
- **Human approval required:** Diagnostic recommendations and `proposed_patch` snippets remain withheld in Step Summaries and PR comments while `PENDING_APPROVAL`, and are revealed only after explicit approval or rejection.
- **Deterministic multi-provider fallback:** Inference tries local Ollama first, optionally cascades to configured free-tier cloud APIs (`LLM_ALLOW_CLOUD=true`), and always falls back to deterministic rules when offline.
- **Secret redaction:** Gitleaks parsing, bounded code snippet loading, and context sanitization redact credentials before writing to storage or prompts.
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
