"""Normalized context contract shared by CI/CD triage agents."""

import json
import os
import re
from pathlib import Path
from typing import Any, Dict


def load_dotenv(path: str = ".env") -> None:
    """Populate missing environment variables from a local .env file."""
    if os.getenv("PYTEST_CURRENT_TEST"):
        return
    env_file = Path(path)
    if not env_file.is_file():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key:
            os.environ.setdefault(key, value.strip().strip("'\""))


MAX_LOG_CHARS = 12000
SECRET_PATTERNS = (
    re.compile(
        r"(?i)\b([A-Z0-9_]*(?:api[_-]?key|access[_-]?key|secret(?:[_-]?(?:access[_-]?key|key|token))?"
        r"|token|password|passwd|authorization|client[_-]?secret)[A-Z0-9_]*)"
        r"(\s*[:=]\s*)(['\"]?)([A-Za-z0-9_./+=-]{8,})\3"
    ),
    re.compile(
        r"(?i)\b(?:authorization|proxy-authorization)\s*:\s*bearer\s+"
        r"[A-Za-z0-9._~+/-]{8,}={0,2}"
    ),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
        r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    ),
)


def redact_text(value: str) -> str:
    """Redact common credential formats before diagnostic analysis."""
    redacted = value
    for pattern in SECRET_PATTERNS:
        if pattern.groups >= 4:
            redacted = pattern.sub(r"\1\2\3[REDACTED]\3", redacted)
        else:
            redacted = pattern.sub("[REDACTED]", redacted)
    return redacted[:MAX_LOG_CHARS]


def sanitize_context(value: Any) -> Any:
    """Recursively redact strings in agent input without changing its shape."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {key: sanitize_context(item) for key, item in value.items()}
    if isinstance(value, list):
        return [sanitize_context(item) for item in value]
    return value


def load_context(category: str, input_path: str) -> Dict[str, Any]:
    """Load raw or structured diagnostics into a bounded agent context."""
    path = Path(input_path)
    if path.is_file():
        raw = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix.lower() == ".json":
            try:
                payload = json.loads(raw)
                if isinstance(payload, dict):
                    context = dict(payload)
                    if "logs" in context and "log" not in context:
                        context["log"] = context["logs"]
                    context = sanitize_context(context)
                    if isinstance(context.get("log"), str):
                        context["log"] = context["log"][:MAX_LOG_CHARS]
                    context.setdefault("category", category)
                    return context
            except json.JSONDecodeError:
                pass
        return {"category": category, "log": redact_text(raw)}

    return {"category": category, "log": redact_text(input_path)}
