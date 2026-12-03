"""Metric calculations for evaluating multi-agent triage performance."""

from dataclasses import dataclass, field
from math import ceil
from typing import List, Dict, Any


@dataclass
class ScenarioEvaluation:
    scenario_id: str
    category: str
    root_cause_matched: bool
    files_matched: bool
    remediation_matched: bool
    latency_ms: float
    actual_root_cause: str
    actual_suggested_fix: str


@dataclass
class EvaluationSummary:
    dataset_version: str = "controlled-v1"
    total_scenarios: int = 0
    passed_root_cause: int = 0
    passed_files: int = 0
    passed_remediation: int = 0
    avg_latency_ms: float = 0.0
    by_category: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    scenario_results: List[ScenarioEvaluation] = field(default_factory=list)

    @property
    def root_cause_accuracy(self) -> float:
        return (self.passed_root_cause / self.total_scenarios * 100) if self.total_scenarios else 0.0

    @property
    def file_identification_rate(self) -> float:
        return (self.passed_files / self.total_scenarios * 100) if self.total_scenarios else 0.0

    @property
    def remediation_actionability(self) -> float:
        return (self.passed_remediation / self.total_scenarios * 100) if self.total_scenarios else 0.0

    @property
    def complete_success_rate(self) -> float:
        complete = sum(
            result.root_cause_matched
            and result.files_matched
            and result.remediation_matched
            for result in self.scenario_results
        )
        return (complete / self.total_scenarios * 100) if self.total_scenarios else 0.0

    @property
    def p95_latency_ms(self) -> float:
        latencies = sorted(result.latency_ms for result in self.scenario_results)
        if not latencies:
            return 0.0
        return latencies[max(0, ceil(len(latencies) * 0.95) - 1)]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dataset_version": self.dataset_version,
            "total_scenarios": self.total_scenarios,
            "root_cause_accuracy_pct": round(self.root_cause_accuracy, 2),
            "file_identification_rate_pct": round(self.file_identification_rate, 2),
            "remediation_actionability_pct": round(self.remediation_actionability, 2),
            "complete_success_rate_pct": round(self.complete_success_rate, 2),
            "avg_latency_ms": round(self.avg_latency_ms, 2),
            "p95_latency_ms": round(self.p95_latency_ms, 2),
            "by_category": self.by_category,
        }
