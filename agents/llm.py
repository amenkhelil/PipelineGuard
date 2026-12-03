"""LLM client interface supporting local Ollama with fallback."""

import json
import logging
import os
import urllib.error
import urllib.request
from typing import Optional

logger = logging.getLogger(__name__)

DEFAULT_OLLAMA_URL = "http://localhost:11434/api/generate"
DEFAULT_MODEL = "qwen2.5-coder:3b"
DEFAULT_MAX_CONTEXT_CHARS = 12000


class LLMClient:
    """Provider-agnostic LLM interface."""

    def __init__(
        self,
        provider: Optional[str] = None,
        endpoint: Optional[str] = None,
        model: Optional[str] = None,
        timeout: float = 8.0,
        max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
    ):
        self.provider = provider or os.getenv("LLM_PROVIDER", "ollama")
        self.endpoint = endpoint or os.getenv("OLLAMA_ENDPOINT", DEFAULT_OLLAMA_URL)
        self.model = model or os.getenv("OLLAMA_MODEL", DEFAULT_MODEL)
        self.timeout = timeout
        self.max_context_chars = max_context_chars

    def generate(self, prompt: str, system: str = "") -> str:
        """Generate text completion from LLM with automatic fallback."""
        prompt = prompt.replace("\x00", "")[:self.max_context_chars]
        system = system.replace("\x00", "")[:2000]
        if self.provider == "ollama":
            response = self._call_ollama(prompt, system)
            if response:
                return response

        return ""

    def _call_ollama(self, prompt: str, system: str = "") -> Optional[str]:
        payload = {
            "model": self.model,
            "prompt": prompt,
            "system": system,
            "stream": False,
        }
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    response = data.get("response", "")
                    if isinstance(response, str):
                        return response.strip()[:4000]
        except (
            urllib.error.URLError,
            urllib.error.HTTPError,
            TimeoutError,
            OSError,
            json.JSONDecodeError,
        ) as exc:
            logger.debug("Ollama unavailable at %s: %s", self.endpoint, exc)

        return None
