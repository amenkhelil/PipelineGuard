"""Data contracts and schemas for multi-agent triage."""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Any
import uuid


class TriageCategory(str, Enum):
    CI = "ci"
    SECURITY = "security"
    DEPLOYMENT = "deployment"


class TriageStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"


@dataclass
class TriageRequest:
    category: str
    context: Dict[str, Any]
    run_id: str = ""

    def validate(self):
        valid = [c.value for c in TriageCategory]
        if self.category not in valid:
            raise ValueError(f"Invalid category '{self.category}'. Expected one of: {valid}")
        if not isinstance(self.context, dict):
            raise ValueError("Field 'context' must be a JSON object")


@dataclass
class TriageResult:
    category: str
    summary: str
    root_cause: str
    suggested_fix: str
    confidence: float
    files_to_inspect: List[str] = field(default_factory=list)
    proposed_patch: str = ""
    provider_used: str = ""
    run_id: str = ""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    status: str = TriageStatus.PENDING_APPROVAL.value
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def approve(self):
        self.status = TriageStatus.APPROVED.value

    def reject(self):
        self.status = TriageStatus.REJECTED.value

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
