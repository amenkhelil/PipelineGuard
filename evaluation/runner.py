"""Automated runner for executing and benchmarking the 20 failure scenarios."""

import argparse
import json
import logging
import tempfile
import time
from pathlib import Path
from typing import List

from agents.orchestrator import TriageOrchestrator
from agents.schema import TriageRequest
from agents.llm import LLMClient
from agents.store import TriageStore
from evaluation.dataset import (
    SCENARIOS,
    HOLDOUT_SCENARIOS,
    FailureScenario,
    load_external_scenarios,
)
from evaluation.metrics import ScenarioEvaluation, EvaluationSummary

logger = logging.getLogger("evaluation")


def evaluate_scenario(orchestrator: TriageOrchestrator, scenario: FailureScenario) -> ScenarioEvaluation:
    """Run agent triage on a single scenario and score accuracy."""
    req = TriageRequest(category=scenario.category, context=scenario.context, run_id=scenario.id)

    start = time.perf_counter()
    result = orchestrator.triage(req)
    latency_ms = (time.perf_counter() - start) * 1000

    # 1. Root cause keyword matching
    rc_text = result.root_cause.lower()
    rc_match = any(kw.lower() in rc_text for kw in scenario.expected_keywords)

    # 2. Affected files matching
    files_str = " ".join(result.files_to_inspect).lower()
    files_match = any(ef.lower() in files_str for ef in scenario.expected_files)

    # 3. Actionable fix keyword matching
    fix_text = result.suggested_fix.lower()
    fix_match = any(fk.lower() in fix_text for fk in scenario.expected_fix_keywords)

    return ScenarioEvaluation(
        scenario_id=scenario.id,
        category=scenario.category,
        root_cause_matched=rc_match,
        files_matched=files_match,
        remediation_matched=fix_match,
        latency_ms=latency_ms,
        actual_root_cause=result.root_cause,
        actual_suggested_fix=result.suggested_fix,
    )


def run_benchmark(
    scenarios: List[FailureScenario] = None,
    output_path: str = "",
    dataset_version: str = "controlled-v1",
    provider: str = "fallback",
) -> EvaluationSummary:
    """Execute full evaluation benchmark over all failure scenarios."""
    scenarios = SCENARIOS if scenarios is None else scenarios
    with tempfile.TemporaryDirectory() as tmp_dir:
        store = TriageStore(str(Path(tmp_dir) / "benchmark.db"))
        orchestrator = TriageOrchestrator(
            llm=LLMClient(provider=provider),
            store=store,
        )
        return _execute_benchmark(orchestrator, scenarios, output_path, dataset_version)


def _execute_benchmark(
    orchestrator: TriageOrchestrator,
    scenarios: List[FailureScenario],
    output_path: str,
    dataset_version: str,
) -> EvaluationSummary:

    summary = EvaluationSummary(
        total_scenarios=len(scenarios),
        dataset_version=dataset_version,
    )
    category_counts = {}

    total_latency = 0.0

    print("\n" + "=" * 70)
    print(f"  PipelineGuard Multi-Agent Benchmark ({len(scenarios)} Scenarios)")
    print("=" * 70)
    print(f"  {'ID':<8} {'Category':<12} {'Root Cause':<12} {'Files':<8} {'Fix':<8} {'Latency':<10}")
    print("  " + "-" * 64)

    for sc in scenarios:
        eval_res = evaluate_scenario(orchestrator, sc)
        summary.scenario_results.append(eval_res)

        total_latency += eval_res.latency_ms
        if eval_res.root_cause_matched:
            summary.passed_root_cause += 1
        if eval_res.files_matched:
            summary.passed_files += 1
        if eval_res.remediation_matched:
            summary.passed_remediation += 1

        cat = sc.category
        if cat not in category_counts:
            category_counts[cat] = {"total": 0, "root_cause_ok": 0, "files_ok": 0, "fix_ok": 0}
        category_counts[cat]["total"] += 1
        if eval_res.root_cause_matched:
            category_counts[cat]["root_cause_ok"] += 1
        if eval_res.files_matched:
            category_counts[cat]["files_ok"] += 1
        if eval_res.remediation_matched:
            category_counts[cat]["fix_ok"] += 1

        rc_symbol = "PASS" if eval_res.root_cause_matched else "FAIL"
        f_symbol = "PASS" if eval_res.files_matched else "FAIL"
        fix_symbol = "PASS" if eval_res.remediation_matched else "FAIL"

        print(
            f"  {eval_res.scenario_id:<8} {eval_res.category:<12} {rc_symbol:<12} "
            f"{f_symbol:<8} {fix_symbol:<8} {eval_res.latency_ms:>6.1f} ms"
        )

    summary.avg_latency_ms = total_latency / len(scenarios) if scenarios else 0.0
    summary.by_category = category_counts

    print("  " + "-" * 64)
    print(f"  Root Cause Accuracy:           {summary.root_cause_accuracy:5.1f}% ({summary.passed_root_cause}/{summary.total_scenarios})")
    print(f"  File Identification Rate:      {summary.file_identification_rate:5.1f}% ({summary.passed_files}/{summary.total_scenarios})")
    print(f"  Remediation Actionability:     {summary.remediation_actionability:5.1f}% ({summary.passed_remediation}/{summary.total_scenarios})")
    print(f"  Complete Scenario Success:     {summary.complete_success_rate:5.1f}%")
    print(f"  Average Agent Latency:         {summary.avg_latency_ms:5.1f} ms")
    print(f"  P95 Agent Latency:             {summary.p95_latency_ms:5.1f} ms")
    print("=" * 70 + "\n")

    if output_path:
        out_file = Path(output_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(json.dumps(summary.to_dict(), indent=2), encoding="utf-8")
        logger.info("Saved benchmark results to %s", output_path)

    return summary


def main():
    parser = argparse.ArgumentParser(description="PipelineGuard Evaluation Benchmark Runner")
    parser.add_argument("--output", default="evaluation/results.json", help="Path to save JSON results")
    parser.add_argument("--dataset-version", default="controlled-v1")
    parser.add_argument(
        "--min-complete-success",
        type=float,
        default=0.0,
        help="Fail when complete scenario success is below this percentage.",
    )
    parser.add_argument(
        "--dataset",
        choices=["controlled", "holdout", "external"],
        default="controlled",
        help="Scenario set to evaluate",
    )
    parser.add_argument(
        "--provider",
        choices=["fallback", "auto", "ollama"],
        default="fallback",
        help="LLM provider mode used during benchmark execution",
    )
    args = parser.parse_args()

    if args.dataset == "external":
        scenarios = load_external_scenarios()
    else:
        scenarios = HOLDOUT_SCENARIOS if args.dataset == "holdout" else SCENARIOS
    dataset_version = args.dataset_version
    if args.dataset == "holdout" and dataset_version == "controlled-v1":
        dataset_version = "holdout-v1"
    elif args.dataset == "external" and dataset_version == "controlled-v1":
        dataset_version = "external-holdout-v1"
    summary = run_benchmark(
        scenarios=scenarios,
        output_path=args.output,
        dataset_version=dataset_version,
        provider=args.provider,
    )
    if summary.complete_success_rate < args.min_complete_success:
        raise SystemExit(
            f"Complete scenario success {summary.complete_success_rate:.1f}% "
            f"is below required {args.min_complete_success:.1f}%."
        )


if __name__ == "__main__":
    main()
