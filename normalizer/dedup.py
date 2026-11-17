"""Deduplication of security findings based on fingerprint."""

import logging
from typing import List

from normalizer.schema import Finding

logger = logging.getLogger(__name__)


def deduplicate(findings: List[Finding]) -> List[Finding]:
    """Remove duplicate findings based on computed fingerprint.

    Keeps the first occurrence of each unique fingerprint.
    """
    seen = set()
    unique = []

    for finding in findings:
        if finding.fingerprint not in seen:
            seen.add(finding.fingerprint)
            unique.append(finding)

    removed = len(findings) - len(unique)
    if removed > 0:
        logger.info("Deduplication removed %d duplicate findings", removed)

    return unique
