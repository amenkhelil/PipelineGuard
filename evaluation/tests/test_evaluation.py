"""Unit tests for the evaluation framework."""

from pathlib import Path
import json
import tempfile
import pytest

# Adjust path so evaluation and agents can be imported from workspace root
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from evaluation.dataset import (  # noqa: E402
    SCENARIOS,
    HOLDOUT_SCENARIOS,
    load_external_scenarios,
)
from evaluation.metrics import EvaluationSummary, ScenarioEvaluation  # noqa: E402
from evaluation.runner import run_benchmark, evaluate_scenario  # noqa: E402
from agents.orchestrator import TriageOrchestrator  # noqa: E402
from agents.llm import LLMClient  # noqa: E402


class TestDataset:

    def test_scenario_count(self):
        assert len(SCENARIOS) == 20
        assert len(HOLDOUT_SCENARIOS) == 6

    def test_scenario_categories(self):
        categories = {s.category for s in SCENARIOS}
        assert categories == {"ci", "security", "deployment"}

        ci_count = sum(1 for s in SCENARIOS if s.category == "ci")
        sec_count = sum(1 for s in SCENARIOS if s.category == "security")
        dep_count = sum(1 for s in SCENARIOS if s.category == "deployment")

        assert ci_count == 7
        assert sec_count == 7
        assert dep_count == 6

    def test_scenario_structure(self):
        for s in SCENARIOS:
            assert s.id
            assert s.title
            assert s.context
            assert len(s.expected_keywords) > 0
            assert len(s.expected_files) > 0
            assert len(s.expected_fix_keywords) > 0

    def test_external_dataset_loads_only_from_explicit_path(self):
        record = {
            "id": "EXT-TEST",
            "category": "ci",
            "title": "External scenario",
            "context": {"log": "test"},
            "expected_keywords": ["test"],
            "expected_files": ["tests/test.py"],
            "expected_fix_keywords": ["test"],
        }
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as handle:
            json.dump([record], handle)
            path = handle.name
        try:
            scenarios = load_external_scenarios(path=path)
            assert scenarios[0].id == "EXT-TEST"
        finally:
            Path(path).unlink()

    def test_external_dataset_rejects_empty_source(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as handle:
            handle.write("[]")
            path = handle.name
        try:
            with pytest.raises(ValueError, match="at least one scenario"):
                load_external_scenarios(path=path)
        finally:
            Path(path).unlink()


class TestMetrics:

    def test_summary_properties(self):
        summary = EvaluationSummary(
            total_scenarios=10,
            passed_root_cause=8,
            passed_files=9,
            passed_remediation=7,
            avg_latency_ms=12.5,
        )
        assert summary.root_cause_accuracy == 80.0
        assert summary.file_identification_rate == 90.0
        assert summary.remediation_actionability == 70.0
        assert summary.complete_success_rate == 0.0

        d = summary.to_dict()
        assert d["total_scenarios"] == 10
        assert d["root_cause_accuracy_pct"] == 80.0
        assert d["p95_latency_ms"] == 0.0

    def test_empty_summary_properties(self):
        summary = EvaluationSummary(total_scenarios=0)
        assert summary.root_cause_accuracy == 0.0
        assert summary.file_identification_rate == 0.0
        assert summary.remediation_actionability == 0.0


class TestRunner:

    def test_evaluate_single_scenario(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            from agents.store import TriageStore
            orchestrator = TriageOrchestrator(
                llm=LLMClient(provider="fallback"),
                store=TriageStore(str(Path(tmp_dir) / "eval.db")),
            )
            scenario = SCENARIOS[0]
            res = evaluate_scenario(orchestrator, scenario)

            assert isinstance(res, ScenarioEvaluation)
            assert res.scenario_id == scenario.id
            assert res.category == "ci"
            assert res.latency_ms >= 0

    def test_run_benchmark_execution(self):
        summary = run_benchmark(scenarios=SCENARIOS[:3])
        assert summary.total_scenarios == 3
        assert len(summary.scenario_results) == 3
        assert summary.avg_latency_ms > 0
