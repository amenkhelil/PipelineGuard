# PipelineGuard 🛡️
### Secure Reusable CI/CD with Multi-Agent AI Failure Triage

PipelineGuard is a security-oriented DevSecOps platform and engineering framework designed to automate continuous integration, static and container security analysis, Kubernetes deployment, and automated failure investigation via specialized AI agents.

---

## 🎯 Architecture & System Design

```
+-----------------------------------------------------------------------------------+
|                              PipelineGuard Ecosystem                              |
+-----------------------------------------------------------------------------------+
                                        |
               +------------------------+------------------------+
               |                                                 |
               v                                                 v
    [ GitHub Actions Workflows ]                      [ Local / Cloud Cluster ]
    • Reusable CI (pytest, flake8, Sonar)             • Kubernetes (kind / k3d)
    • Reusable Security (Semgrep, Gitleaks,           • Helm Chart Packaging
      Trivy, Checkov)                                 • Ingress + Network Policies
    • Reusable Deploy (GHCR, Helm rollout)            • OWASP ZAP Baseline DAST
               |                                                 |
               +------------------------+------------------------+
                                        |
                                        v
                       [ Security Findings Normalizer ]
                       • Ingests SARIF & JSON scan reports
                       • Normalizes to unified schema (Pydantic)
                       • Deduplicates findings across tools
                       • Stores in lightweight SQLite database
                                        |
                                        v
                       [ Multi-Agent AI Triage System ]
                       • Fast-API async orchestration layer
                       • LangGraph state machine workflow
                       • Local LLM inference via Ollama (Qwen 2.5 Coder 3B)
                       • Human-in-the-Loop approval gate
                       • Specialized Agents:
                           1. CI Failure Agent
                           2. Vulnerability Agent
                           3. Deployment Failure Agent
```

---

## 📁 Repository Structure

```text
PipelineGuard/
├── .github/
│   └── workflows/
│       ├── reusable-ci.yml             # Reusable CI workflow (tests, lint, SonarCloud)
│       ├── reusable-security.yml       # Reusable DevSecOps workflow (Semgrep, Gitleaks, Trivy, Checkov)
│       ├── reusable-deploy.yml         # Reusable deployment workflow (GHCR, Helm rollout)
│       └── pipeline.yml                # Main entrypoint workflow invoking reusable modules
├── app/                                # Target Microservice (SecureShare Flask Application)
│   ├── app.py                          # Application entrypoint & routes
│   ├── init_db.py                      # Database initialization utility
│   ├── requirements.txt                # Runtime dependencies
│   ├── requirements-dev.txt            # Development & testing dependencies
│   ├── Dockerfile                      # Non-root container specification
│   ├── docker-compose.yml              # Standalone container orchestration
│   ├── sonar-project.properties        # SonarCloud analysis configuration
│   ├── models/                         # Database schema models (SQLAlchemy)
│   ├── static/                         # Assets (CSS/JS)
│   ├── templates/                      # Jinja2 presentation templates
│   ├── k8s/                            # Raw Kubernetes manifests
│   └── tests/                          # Automated Pytest test suite
├── helm/                               # Packaging & deployment (Phase 4)
│   └── secureshare/                    # Helm chart for application and Postgres
├── normalizer/                         # Security Findings Normalizer (Phase 3)
│   ├── parsers/                        # SARIF & JSON tool-specific parsers
│   ├── schema.py                       # Unified finding model
│   ├── dedup.py                        # Cross-tool deduplication engine
│   └── store.py                        # SQLite persistence engine
├── agents/                             # Multi-Agent AI System (Phase 5)
│   ├── api.py                          # FastAPI service endpoints
│   ├── orchestrator.py                 # LangGraph triage graph
│   ├── ci_agent.py                     # Pipeline failure specialist
│   ├── vuln_agent.py                   # Vulnerability analysis specialist
│   ├── deploy_agent.py                 # Kubernetes runtime specialist
│   └── tools.py                        # Read-only allow-listed diagnostic tools
├── evaluation/                         # Evaluation Framework (Phase 6)
│   ├── scenarios/                      # 20 controlled failure scenarios
│   ├── runner.py                       # Automated benchmark runner
│   └── metrics.py                      # Accuracy & reliability metrics
├── pipeline.yml                        # PipelineGuard project configuration
├── .env.example                        # Environment variable template
├── .gitignore                          # Root ignore specification
└── README.md
```

---

## 🚀 Quickstart & Local Verification

### 1. Prerequisites
- Python 3.11+
- Docker Desktop 27+
- Git

### 2. Local Setup
```powershell
# Clone the repository
git clone https://github.com/amenkhelil/PipelineGuard.git
cd PipelineGuard

# Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install development & test dependencies
pip install -r app/requirements-dev.txt
```

### 3. Run Automated Tests
```powershell
# Execute the Pytest test suite
pytest app/tests -v
```

### 4. Code Quality & Linting
```powershell
# Verify PEP8 compliance
flake8 app/app.py app/models app/tests --max-line-length=120 --extend-ignore=E501,W503 --statistics
```

---

## 🔒 Security & Privacy Guarantees
- **Read-Only Agent Tools:** AI agents are restricted to read-only diagnostic tools. No arbitrary shell execution or automated code modifications are permitted.
- **Human-in-the-Loop:** All remediation recommendations generated by AI triage agents require explicit human approval before publishing.
- **Deterministic Evaluation:** System performance is measured against 20 controlled, ground-truth failure scenarios with real evaluation metrics.

---

## 👤 Author
**Amenallah Khelil**  
Telecommunications Engineering Student specializing in Networks & Cloud Infrastructure at ENET'Com.  
- GitHub: [@amenkhelil](https://github.com/amenkhelil)  
- LinkedIn: [amenallah-khelil](https://www.linkedin.com/in/amenallah-khelil)

