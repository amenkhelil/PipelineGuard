"""LLM client interface supporting local Ollama with fallback."""

import json
import logging
import os
import time
import urllib.error
import urllib.request
from typing import List, Optional, Tuple

from agents.context import redact_text

logger = logging.getLogger(__name__)

DEFAULT_OLLAMA_URL = "http://localhost:11434/api/generate"
DEFAULT_MODEL = "qwen2.5-coder:3b"
DEFAULT_MAX_CONTEXT_CHARS = 12000
DEFAULT_PROVIDER_ORDER = ("ollama", "github", "groq", "gemini", "openrouter")
DEFAULT_GITHUB_MODELS_URL = "https://models.inference.ai.azure.com/chat/completions"
DEFAULT_GITHUB_MODEL = "gpt-4o-mini"
DEFAULT_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_GROQ_MODEL = "llama-3.1-8b-instant"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_OPENROUTER_MODEL = "meta-llama/llama-3.1-8b-instruct:free"


def _is_truthy(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def parse_diagnosis(response: str) -> Optional[Tuple[str, str]]:
    """Read the two labeled fields used for model-generated diagnoses."""
    fields = {}
    for line in response.splitlines():
        label, separator, value = line.partition(":")
        if not separator:
            continue
        label = label.strip().lower().strip("* ")
        value = value.strip()
        if label in {"root cause", "suggested fix"} and value:
            fields.setdefault(label, value)

    if "root cause" not in fields or "suggested fix" not in fields:
        return None
    return fields["root cause"], fields["suggested fix"]


def parse_patch(response: str) -> str:
    """Extract an optional proposed patch snippet from model output."""
    if not response:
        return ""
    marker = "proposed patch:"
    lower = response.lower()
    idx = lower.find(marker)
    if idx == -1:
        return ""
    snippet = response[idx + len(marker):].strip()
    if snippet.startswith("```"):
        lines = snippet.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            snippet = "\n".join(lines[1:-1]).strip()
    return snippet[:1500]


class LLMClient:
    """Multi-provider LLM interface with local-first cascade and fallback."""

    def __init__(
        self,
        provider: Optional[str] = None,
        endpoint: Optional[str] = None,
        model: Optional[str] = None,
        timeout: float = 8.0,
        max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
        providers: Optional[List[str]] = None,
    ):
        self.provider = (provider or os.getenv("LLM_PROVIDER", "auto")).strip().lower()
        self.endpoint = endpoint or os.getenv("OLLAMA_ENDPOINT", DEFAULT_OLLAMA_URL)
        self.model = model or os.getenv("OLLAMA_MODEL", DEFAULT_MODEL)
        self.timeout = float(os.getenv("LLM_TIMEOUT", str(timeout)))
        self.total_timeout = float(
            os.getenv("LLM_TOTAL_TIMEOUT", str(min(max(self.timeout * 2.5, self.timeout), 20.0)))
        )
        self.max_context_chars = max_context_chars
        self.last_provider = "fallback"
        if providers is not None:
            self.providers = [p.strip().lower() for p in providers if p.strip()]
        else:
            env_order = os.getenv("LLM_PROVIDERS", "").strip()
            if env_order and env_order.lower() != "auto":
                self.providers = [p.strip().lower() for p in env_order.split(",") if p.strip()]
            else:
                self.providers = list(DEFAULT_PROVIDER_ORDER)

    def _cloud_allowed(self) -> bool:
        raw = os.getenv("LLM_ALLOW_CLOUD", "").strip()
        return _is_truthy(raw)

    def _github_allowed(self) -> bool:
        return self._cloud_allowed()

    def _resolve_chain(self) -> List[str]:
        if self.provider == "fallback":
            return []
        if self.provider == "auto":
            return list(self.providers)
        if "," in self.provider:
            return [p.strip() for p in self.provider.split(",") if p.strip()]
        return [self.provider]

    def generate(self, prompt: str, system: str = "") -> str:
        """Generate text completion across configured LLM providers with fallback."""
        prompt = redact_text(prompt.replace("\x00", ""))[:self.max_context_chars]
        system = redact_text(system.replace("\x00", ""))[:2000]
        self.last_provider = "fallback"
        deadline = time.monotonic() + self.total_timeout

        for backend in self._resolve_chain():
            if backend == "fallback":
                return ""
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                logger.warning("LLM cascade exceeded %.1fs total budget; falling back.", self.total_timeout)
                return ""
            response = self._call_backend(
                backend, prompt, system, timeout=min(self.timeout, remaining)
            )
            if response:
                self.last_provider = backend
                return response

        return ""

    def _call_backend(
        self, backend: str, prompt: str, system: str, timeout: float
    ) -> Optional[str]:
        if backend == "ollama":
            return self._call_ollama(prompt, system, timeout)

        if backend == "github":
            if not self._github_allowed():
                return None
            token = os.getenv("GITHUB_MODELS_TOKEN", "") or os.getenv("GITHUB_TOKEN", "")
            if not token:
                return None
            return self._call_openai_chat(
                url=os.getenv("GITHUB_MODELS_URL", DEFAULT_GITHUB_MODELS_URL),
                api_key=token,
                model=os.getenv("GITHUB_MODELS_MODEL", DEFAULT_GITHUB_MODEL),
                prompt=prompt,
                system=system,
                provider_label="github",
                timeout=timeout,
            )

        cloud_env_keys = {
            "groq": "GROQ_API_KEY",
            "gemini": "GEMINI_API_KEY",
            "openrouter": "OPENROUTER_API_KEY",
        }
        if not self._cloud_allowed():
            key_var = cloud_env_keys.get(backend)
            if key_var and os.getenv(key_var, "").strip():
                logger.warning(
                    "Skipping %s (%s is set) because LLM_ALLOW_CLOUD is disabled.",
                    backend,
                    key_var,
                )
            return None

        if backend == "groq":
            key = os.getenv("GROQ_API_KEY", "").strip()
            if not key:
                return None
            return self._call_openai_chat(
                url=os.getenv("GROQ_ENDPOINT", DEFAULT_GROQ_URL),
                api_key=key,
                model=os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL),
                prompt=prompt,
                system=system,
                provider_label="groq",
                timeout=timeout,
            )

        if backend == "gemini":
            key = os.getenv("GEMINI_API_KEY", "").strip()
            if not key:
                return None
            return self._call_gemini(key, prompt, system, timeout)

        if backend == "openrouter":
            key = os.getenv("OPENROUTER_API_KEY", "").strip()
            if not key:
                return None
            return self._call_openai_chat(
                url=os.getenv("OPENROUTER_ENDPOINT", DEFAULT_OPENROUTER_URL),
                api_key=key,
                model=os.getenv("OPENROUTER_MODEL", DEFAULT_OPENROUTER_MODEL),
                prompt=prompt,
                system=system,
                provider_label="openrouter",
                timeout=timeout,
            )

        return None

    def _post_json(
        self,
        url: str,
        payload: dict,
        headers: dict,
        provider_label: str,
        timeout: Optional[float] = None,
    ) -> Optional[dict]:
        request_timeout = self.timeout if timeout is None else timeout
        if request_timeout <= 0:
            return None
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=request_timeout) as resp:
                if resp.status == 200:
                    return json.loads(resp.read().decode("utf-8"))
        except (
            urllib.error.URLError,
            urllib.error.HTTPError,
            TimeoutError,
            OSError,
            json.JSONDecodeError,
        ) as exc:
            logger.debug("Provider %s unavailable at %s: %s", provider_label, url, exc)
        return None

    def _call_ollama(
        self, prompt: str, system: str = "", timeout: Optional[float] = None
    ) -> Optional[str]:
        payload = {
            "model": self.model,
            "prompt": prompt,
            "system": system,
            "stream": False,
        }
        data = self._post_json(self.endpoint, payload, {}, "ollama", timeout)
        response = (data or {}).get("response", "")
        if isinstance(response, str) and response.strip():
            return response.strip()[:4000]
        return None

    def _call_openai_chat(
        self,
        url: str,
        api_key: str,
        model: str,
        prompt: str,
        system: str,
        provider_label: str,
        timeout: Optional[float] = None,
    ) -> Optional[str]:
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        payload = {
            "model": model,
            "messages": messages,
            "temperature": 0.2,
            "max_tokens": 512,
        }
        data = self._post_json(
            url, payload, {"Authorization": f"Bearer {api_key}"}, provider_label, timeout
        )
        choices = (data or {}).get("choices") or []
        if not choices or not isinstance(choices, list):
            return None
        content = (choices[0].get("message") or {}).get("content", "")
        if isinstance(content, str) and content.strip():
            return content.strip()[:4000]
        return None

    def _call_gemini(
        self,
        api_key: str,
        prompt: str,
        system: str = "",
        timeout: Optional[float] = None,
    ) -> Optional[str]:
        model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        payload: dict = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 512},
        }
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        data = self._post_json(
            url, payload, {"x-goog-api-key": api_key}, "gemini", timeout
        )
        candidates = (data or {}).get("candidates") or []
        if not candidates or not isinstance(candidates, list):
            return None
        parts = ((candidates[0].get("content") or {}).get("parts")) or []
        texts = [p.get("text", "") for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
        combined = "".join(texts).strip()
        return combined[:4000] if combined else None
