"""Orchestration engine coordinating specialist triage agents and human approval."""

import logging
from typing import Dict, List, Optional
from agents.schema import TriageRequest, TriageResult, TriageCategory, TriageStatus
from agents.ci_agent import CIFailureAgent
from agents.vuln_agent import VulnerabilityAgent
from agents.deploy_agent import DeploymentAgent
from agents.llm import LLMClient
from agents.store import create_store
from agents.context import sanitize_context

logger = logging.getLogger(__name__)


class TriageOrchestrator:
    """Coordinates specialist agents and manages human-in-the-loop review."""

    def __init__(self, llm: Optional[LLMClient] = None, store=None):
        client = llm or LLMClient()
        self.llm = client
        self.ci_agent = CIFailureAgent(client)
        self.vuln_agent = VulnerabilityAgent(client)
        self.deploy_agent = DeploymentAgent(client)
        self.store = store or create_store()
        self.history: Dict[str, TriageResult] = {}

    def triage(self, request: TriageRequest) -> TriageResult:
        """Route request to specialist agent and store result for review."""
        request.validate()
        request.context = sanitize_context(request.context)

        if request.category == TriageCategory.CI.value:
            result = self.ci_agent.analyze(request.context)
        elif request.category == TriageCategory.SECURITY.value:
            result = self.vuln_agent.analyze(request.context)
        elif request.category == TriageCategory.DEPLOYMENT.value:
            result = self.deploy_agent.analyze(request.context)
        else:
            raise ValueError(f"Unsupported triage category: {request.category}")

        result.run_id = request.run_id
        if not result.provider_used:
            result.provider_used = getattr(self.llm, "last_provider", "") or "fallback"
        self.history[result.id] = result
        self.store.save(result)
        logger.info("Triage %s completed for category %s", result.id, request.category)
        return result

    def get(self, triage_id: str) -> Optional[TriageResult]:
        """Retrieve triage record by ID."""
        item = self.store.get(triage_id)
        if item:
            self.history[triage_id] = item
        return item

    def approve(self, triage_id: str, actor: str = "system") -> Optional[TriageResult]:
        """Human approval action to release recommendation."""
        item = self.get(triage_id)
        if not item or item.status != TriageStatus.PENDING_APPROVAL.value:
            return None
        item.approve()
        if not self.store.update_status(triage_id, item.status, actor):
            return None
        logger.info("Triage %s approved", triage_id)
        return item

    def reject(self, triage_id: str, actor: str = "system") -> Optional[TriageResult]:
        """Human rejection action for inaccurate triage recommendation."""
        item = self.get(triage_id)
        if not item or item.status != TriageStatus.PENDING_APPROVAL.value:
            return None
        item.reject()
        if not self.store.update_status(triage_id, item.status, actor):
            return None
        logger.info("Triage %s rejected", triage_id)
        return item

    def list_pending(self) -> List[TriageResult]:
        """Return all triage decisions awaiting human review."""
        if hasattr(self.store, "list_pending"):
            pending = self.store.list_pending()
        else:
            pending = [
                r for r in self.store.load_all().values()
                if r.status == TriageStatus.PENDING_APPROVAL.value
            ]
        for item in pending:
            self.history[item.id] = item
        return pending
