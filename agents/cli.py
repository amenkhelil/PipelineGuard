"""Command-line interface for PipelineGuard Triage Agents.

Enables direct execution of triage agents in CI/CD runners, terminal sessions,
or automated failure handlers without running an HTTP daemon.
"""

import argparse
import json
import os
import re
from pathlib import Path
from typing import Dict, Any

from agents.orchestrator import TriageOrchestrator
from agents.schema import TriageRequest, TriageCategory, TriageResult
from agents.llm import LLMClient
from agents.context import load_context, load_dotenv, sanitize_context
from agents.store import create_store


def build_context(category: str, input_path: str, db_path: str = "") -> Dict[str, Any]:
    """Prepare agent context dictionary from input argument."""
    p = Path(input_path)
    context: Dict[str, Any] = {}

    if category == TriageCategory.CI.value:
        loaded = load_context(category, input_path)
        if "log" not in loaded and not isinstance(loaded.get("logs"), str):
            loaded["log"] = ""
        return loaded

    elif category == TriageCategory.SECURITY.value:
        if p.is_file() and p.suffix == ".json":
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid findings JSON file: {p}") from exc
            if not isinstance(data, (list, dict)):
                raise ValueError(f"Findings JSON must be an array or object: {p}")
            if isinstance(data, dict):
                if "findings" not in data and not isinstance(data.get("log"), str):
                    raise ValueError(
                        f"Findings JSON object must contain 'findings' or 'log': {p}"
                    )
                findings = data.get("findings", [])
                if isinstance(data.get("log"), str):
                    context["log"] = sanitize_context(data["log"])
            else:
                findings = data
            if not isinstance(findings, list) or not all(
                isinstance(finding, dict) for finding in findings
            ):
                raise ValueError(f"Findings must be an array of objects: {p}")
            context["findings"] = sanitize_context(findings)
        elif p.is_file() and p.suffix in (".db", ".sqlite", ".sqlite3"):
            context["db_path"] = str(p)
        elif p.is_file():
            context["log"] = sanitize_context(p.read_text(encoding="utf-8", errors="replace"))
        elif input_path and not db_path:
            context["log"] = sanitize_context(input_path)
        if db_path:
            context["db_path"] = db_path

    elif category == TriageCategory.DEPLOYMENT.value:
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    if not all(isinstance(event, dict) for event in data):
                        raise ValueError(f"Deployment events must be JSON objects: {p}")
                    context["events"] = sanitize_context(data)
                elif isinstance(data, dict):
                    if not any(key in data for key in ("events", "pod_log", "exit_code")):
                        raise ValueError(f"Deployment JSON must contain diagnostic data: {p}")
                    events = data.get("events", [])
                    pod_log = data.get("pod_log", "")
                    exit_code = data.get("exit_code")
                    if not isinstance(events, list) or not all(
                        isinstance(event, dict) for event in events
                    ):
                        raise ValueError(f"Deployment events must be an array of objects: {p}")
                    if not isinstance(pod_log, str):
                        raise ValueError(f"Deployment 'pod_log' must be a string: {p}")
                    if exit_code is not None and not isinstance(exit_code, int):
                        raise ValueError(f"Deployment 'exit_code' must be an integer: {p}")
                    context["events"] = sanitize_context(events)
                    context["pod_log"] = sanitize_context(pod_log)
                    context["exit_code"] = exit_code
                    chart_path = data.get("chart_path")
                    if isinstance(chart_path, str) and chart_path.strip():
                        context["chart_path"] = sanitize_context(chart_path.strip())
            except json.JSONDecodeError:
                context["pod_log"] = sanitize_context(
                    p.read_text(encoding="utf-8", errors="replace")
                )
        else:
            context["pod_log"] = sanitize_context(input_path)

    return context


def format_step_summary(result: TriageResult) -> str:
    """Generate Markdown text for GitHub Actions step summary."""
    def safe_text(value: str) -> str:
        value = " ".join(str(value).split())
        return re.sub(r"([\\`*_{}\[\]()#+!|<>~])", r"\\\1", value)

    files_md = (
        "\n".join(f"- `{safe_text(f)}`" for f in result.files_to_inspect)
        if result.files_to_inspect
        else "None"
    )
    patch_section = ""
    if result.status == "pending_approval":
        remediation = (
            "Recommendation withheld pending explicit human approval. "
            "Use the persisted triage record to review and approve it."
        )
    elif result.status == "approved":
        remediation = safe_text(result.suggested_fix)
        if result.proposed_patch.strip():
            safe_patch = result.proposed_patch.strip().replace("```", "'''")
            patch_section = f"\n#### Proposed Patch\n```\n{safe_patch}\n```\n"
    else:
        remediation = "Recommendation rejected during human review."
    return f"""### PipelineGuard Failure Triage Report

| Attribute | Details |
| :--- | :--- |
| **Category** | `{safe_text(result.category.upper())}` |
| **Status** | `{result.status}` |
| **Heuristic score** | `{result.confidence * 100:.1f}%` |
| **Engine** | `{safe_text(result.provider_used or "fallback")}` |

#### Root Cause Analysis
> {safe_text(result.root_cause)}

#### Actionable Remediation
{remediation}
{patch_section}
#### Files to Inspect
{files_md}
"""


def _write_outputs(result: TriageResult, args: argparse.Namespace) -> None:
    """Persist requested JSON, Markdown, and GitHub step-summary outputs."""
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")

    summary_md = format_step_summary(result) if (args.output_markdown or args.step_summary) else ""
    if args.output_markdown:
        markdown_path = Path(args.output_markdown)
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text(summary_md, encoding="utf-8")

    if args.step_summary:
        env_summary_file = os.getenv("GITHUB_STEP_SUMMARY")
        if env_summary_file:
            with open(env_summary_file, "a", encoding="utf-8") as f:
                f.write("\n" + summary_md + "\n")
        else:
            print(summary_md)


def _sync_decision_to_store(result: TriageResult) -> None:
    """Persist CLI approval transitions when a configured database is present."""
    db_url = os.getenv("TRIAGE_DATABASE_URL", "")
    db_path = Path(os.getenv("TRIAGE_DB_PATH", "triage.db"))
    if not db_url.startswith(("postgresql://", "postgres://")) and not db_path.exists():
        return
    store = create_store()
    if store.get(result.id) is None:
        pending = TriageResult(**{**result.to_dict(), "status": "pending_approval"})
        store.save(pending)
    store.update_status(result.id, result.status, actor="cli-reviewer")


def main():
    load_dotenv()
    parser = argparse.ArgumentParser(description="PipelineGuard Triage CLI")
    parser.add_argument(
        "--category",
        required=False,
        default=TriageCategory.CI.value,
        choices=[c.value for c in TriageCategory],
        help="Failure domain (ci, security, deployment)",
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to failure log, findings JSON/DB, or raw diagnostic string",
    )
    parser.add_argument(
        "--db-path",
        default="",
        help="Optional SQLite database path for security findings query",
    )
    parser.add_argument(
        "--run-id",
        default="",
        help="Optional pipeline run identifier",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Path to export structured triage JSON result",
    )
    parser.add_argument(
        "--step-summary",
        action="store_true",
        help="Append Markdown summary to $GITHUB_STEP_SUMMARY environment file",
    )
    parser.add_argument(
        "--decision",
        choices=["approve", "reject"],
        help="Apply a human decision to a pending JSON triage result.",
    )
    parser.add_argument(
        "--output-markdown",
        default="",
        help="Write the rendered decision summary to a Markdown file.",
    )

    args = parser.parse_args()

    if args.decision:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        allowed = set(TriageResult.__dataclass_fields__)
        filtered = {k: v for k, v in data.items() if k in allowed}
        result = TriageResult(**filtered)
        if result.status != "pending_approval":
            raise SystemExit("Only pending triage results can be approved or rejected.")
        if args.decision == "approve":
            result.approve()
        else:
            result.reject()
        _sync_decision_to_store(result)
        _write_outputs(result, args)
        return

    context = build_context(args.category, args.input, db_path=args.db_path)
    orchestrator = TriageOrchestrator(llm=LLMClient())

    req = TriageRequest(category=args.category, context=context, run_id=args.run_id)
    result = orchestrator.triage(req)

    print("\n" + "=" * 65)
    print(f"  PipelineGuard Triage Diagnosis [{result.category.upper()}]")
    print("=" * 65)
    print(f"  Summary:     {result.summary}")
    print(f"  Root Cause:  {result.root_cause}")
    if result.status == "approved":
        print(f"  Fix:         {result.suggested_fix}")
    else:
        print("  Fix:         Recommendation withheld pending human approval")
    print(f"  Heuristic score: {result.confidence * 100:.1f}%")
    print(f"  Engine:      {result.provider_used or 'fallback'}")
    if result.files_to_inspect:
        print(f"  Inspect:     {', '.join(result.files_to_inspect)}")
    print("=" * 65 + "\n")

    _write_outputs(result, args)


if __name__ == "__main__":
    main()
