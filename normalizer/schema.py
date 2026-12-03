"""Unified finding schema for all security scanners."""

import hashlib
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class FindingType(Enum):
    SECRET = "secret"
    SAST = "sast"
    SCA = "sca"
    IAC = "iac"


class Scanner(Enum):
    GITLEAKS = "gitleaks"
    SEMGREP = "semgrep"
    TRIVY = "trivy"
    CHECKOV = "checkov"


@dataclass
class Finding:
    """A single normalized security finding."""

    scanner: str
    finding_type: str
    severity: str
    title: str
    description: str
    file_path: str = ""
    line_start: int = 0
    line_end: int = 0
    rule_id: str = ""
    cwe: str = ""
    cve: str = ""
    confidence: str = ""
    raw_evidence: str = ""
    remediation: str = ""
    fingerprint: str = field(default="", init=False)
    timestamp: str = field(default="", init=False)

    def __post_init__(self):
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.fingerprint = self._compute_fingerprint()

    def _compute_fingerprint(self) -> str:
        """Deterministic hash for deduplication.

        Uses finding identity rather than scanner identity so equivalent
        reports from different tools can be consolidated.
        """
        key = (
            f"{self.finding_type}:{self.rule_id}:{self.file_path}:"
            f"{self.line_start}:{self.cwe}:{self.cve}"
        )
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)
