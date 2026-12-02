"""M5 - LLM provider abstraction.

One small interface (:meth:`LLMClient.generate`) with four back ends selected by
``LLM_PROVIDER``:

* ``ollama`` - local model through the Ollama HTTP API (default: qwen2.5-coder:7b)
* ``gemini`` - Google Gemini REST API (``GEMINI_API_KEY``)
* ``groq``   - Groq's OpenAI-compatible REST API (``GROQ_API_KEY``)
* ``mock``   - deterministic offline heuristics, no model or network needed

Plain ``requests`` calls are used for all hosted APIs, so no vendor SDK is needed.
"""
from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from typing import Any, Optional

import requests

from config import Settings

from . import mock_llm

log = logging.getLogger(__name__)


class LLMError(RuntimeError):
    """A single LLM request failed."""


class TransientLLMError(LLMError):
    """Timeout / rate limit / 5xx: worth one retry."""


class LLMUnavailableError(LLMError):
    """The back end cannot be used at all (not running, no key, unknown model). Fatal for a run."""


class LLMClient(ABC):
    """Common interface for all providers."""

    provider = "base"

    def __init__(self, model: str, timeout: int = 180, retries: int = 1) -> None:
        self.model = model
        self.timeout = timeout
        self.retries = retries

    def generate(self, prompt: str, *, system: str = "", temperature: float = 0.0,
                 seed: Optional[int] = None, json_mode: bool = True) -> str:
        """Return the model's text reply, retrying once on transient errors."""
        attempt = 0
        while True:
            try:
                return self._generate(prompt, system=system, temperature=temperature, seed=seed,
                                      json_mode=json_mode)
            except TransientLLMError as exc:
                if attempt >= self.retries:
                    raise
                attempt += 1
                log.warning("%s: transient error (%s) - retrying", self.provider, exc)
                time.sleep(2 * attempt)

    @abstractmethod
    def _generate(self, prompt: str, *, system: str, temperature: float, seed: Optional[int],
                  json_mode: bool) -> str:
        ...

    def check_available(self) -> tuple[bool, str]:
        """Cheap readiness check for the UI: (ok, message)."""
        return True, f"{self.provider}: ready"

    # ------------------------------------------------------------------ shared HTTP helper
    def _post(self, url: str, payload: dict[str, Any], headers: Optional[dict[str, str]] = None) -> dict[str, Any]:
        try:
            # (connect, read) timeouts: fail fast if the server is down, wait long for generation
            resp = requests.post(url, json=payload, headers=headers or {}, timeout=(10, self.timeout))
        except requests.ConnectTimeout as exc:  # subclass of both ConnectionError and Timeout
            raise LLMUnavailableError(self._connection_hint()) from exc
        except requests.Timeout as exc:
            raise TransientLLMError(f"{self.provider} request timed out after {self.timeout}s") from exc
        except requests.ConnectionError as exc:
            raise LLMUnavailableError(self._connection_hint()) from exc
        if resp.status_code in (401, 403):
            raise LLMUnavailableError(f"{self.provider} rejected the API key (HTTP {resp.status_code}).")
        if resp.status_code == 404:
            raise LLMUnavailableError(self._not_found_hint(resp))
        if resp.status_code == 429 or resp.status_code >= 500:
            raise TransientLLMError(f"{self.provider} HTTP {resp.status_code}: {resp.text[:200]}")
        if resp.status_code >= 400:
            raise LLMError(f"{self.provider} HTTP {resp.status_code}: {resp.text[:300]}")
        try:
            return resp.json()
        except ValueError as exc:
            raise LLMError(f"{self.provider} returned non-JSON HTTP body") from exc

    def _connection_hint(self) -> str:
        return f"Cannot reach the {self.provider} API. Check your internet connection."

    def _not_found_hint(self, resp: requests.Response) -> str:
        return f"{self.provider}: model '{self.model}' not found (HTTP 404)."


class OllamaClient(LLMClient):
    """Local model served by Ollama (``ollama serve``)."""

    provider = "ollama"

    def __init__(self, model: str, base_url: str = "http://localhost:11434", timeout: int = 180) -> None:
        super().__init__(model, timeout)
        self.base_url = base_url.rstrip("/")

    def _generate(self, prompt, *, system, temperature, seed, json_mode):
        messages = ([{"role": "system", "content": system}] if system else []) + \
                   [{"role": "user", "content": prompt}]
        options: dict[str, Any] = {"temperature": temperature, "num_ctx": 8192}
        if seed is not None:
            options["seed"] = seed
        payload: dict[str, Any] = {"model": self.model, "messages": messages, "stream": False, "options": options}
        if json_mode:
            payload["format"] = "json"
        data = self._post(f"{self.base_url}/api/chat", payload)
        return str(data.get("message", {}).get("content", ""))

    def _connection_hint(self) -> str:
        return (f"Cannot connect to Ollama at {self.base_url}. Start it with `ollama serve` and pull the model "
                f"with `ollama pull {self.model}` - or use the offline mock provider (--provider mock / "
                f"select 'mock' in the sidebar).")

    def _not_found_hint(self, resp) -> str:
        return f"Ollama does not have the model '{self.model}'. Run: ollama pull {self.model}"

    def check_available(self) -> tuple[bool, str]:
        try:
            resp = requests.get(f"{self.base_url}/api/tags", timeout=2)
            names = {m.get("name", "") for m in resp.json().get("models", [])}
        except Exception:  # noqa: BLE001
            return False, f"Ollama is not running at {self.base_url} (start `ollama serve`, or use mock)."
        if self.model not in names and f"{self.model}:latest" not in names:
            return False, f"Ollama is running but '{self.model}' is not pulled: ollama pull {self.model}"
        return True, f"Ollama ready ({self.model})"


class GeminiClient(LLMClient):
    """Google Gemini via the public REST endpoint."""

    provider = "gemini"
    URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    def __init__(self, model: str, api_key: str, timeout: int = 180) -> None:
        super().__init__(model, timeout)
        self.api_key = api_key

    def _generate(self, prompt, *, system, temperature, seed, json_mode):
        if not self.api_key:
            raise LLMUnavailableError("GEMINI_API_KEY is not set (add it to .env or use another provider).")
        config: dict[str, Any] = {"temperature": temperature}
        if json_mode:
            config["responseMimeType"] = "application/json"
        payload: dict[str, Any] = {"contents": [{"role": "user", "parts": [{"text": prompt}]}],
                                   "generationConfig": config}
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        data = self._post(self.URL.format(model=self.model), payload, headers={"x-goog-api-key": self.api_key})
        try:
            return "".join(p.get("text", "") for p in data["candidates"][0]["content"]["parts"])
        except (KeyError, IndexError) as exc:
            raise LLMError(f"Gemini returned no text (possibly blocked): {str(data)[:200]}") from exc

    def check_available(self) -> tuple[bool, str]:
        return (True, f"Gemini key set ({self.model})") if self.api_key else (False, "GEMINI_API_KEY is not set")


class GroqClient(LLMClient):
    """Groq's OpenAI-compatible chat completions API."""

    provider = "groq"
    URL = "https://api.groq.com/openai/v1/chat/completions"

    def __init__(self, model: str, api_key: str, timeout: int = 180) -> None:
        super().__init__(model, timeout)
        self.api_key = api_key

    def _generate(self, prompt, *, system, temperature, seed, json_mode):
        if not self.api_key:
            raise LLMUnavailableError("GROQ_API_KEY is not set (add it to .env or use another provider).")
        messages = ([{"role": "system", "content": system}] if system else []) + \
                   [{"role": "user", "content": prompt}]
        payload: dict[str, Any] = {"model": self.model, "messages": messages, "temperature": temperature}
        if seed is not None:
            payload["seed"] = seed
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        data = self._post(self.URL, payload, headers={"Authorization": f"Bearer {self.api_key}"})
        try:
            return str(data["choices"][0]["message"]["content"])
        except (KeyError, IndexError) as exc:
            raise LLMError(f"Groq returned an unexpected body: {str(data)[:200]}") from exc

    def check_available(self) -> tuple[bool, str]:
        return (True, f"Groq key set ({self.model})") if self.api_key else (False, "GROQ_API_KEY is not set")


class MockClient(LLMClient):
    """Offline, deterministic stand-in (see :mod:`vulnlens.mock_llm`).

    Model ``mock-heuristic-v1`` (default) is fairly reliable. Any model name containing
    ``noisy`` (e.g. ``mock-noisy``) simulates a less reliable model: sampled runs
    disagree and hallucinate evidence more often (only when k > 1).
    """

    provider = "mock"

    def _generate(self, prompt, *, system, temperature, seed, json_mode):
        noise = 0.3 if "noisy" in self.model.lower() else 0.0
        return mock_llm.respond(prompt, temperature=temperature, seed=seed, noise=noise)

    def check_available(self) -> tuple[bool, str]:
        kind = "simulated unreliable model" if "noisy" in self.model.lower() else "offline heuristics"
        return True, f"Mock LLM ({kind} - for demos and tests, not a real model)"


def get_llm(settings: Settings) -> LLMClient:
    """Factory: build the client selected in the settings."""
    provider = settings.provider.lower()
    if provider == "ollama":
        return OllamaClient(settings.model_name, settings.ollama_url, settings.timeout)
    if provider == "gemini":
        return GeminiClient(settings.model_name, settings.gemini_api_key, settings.timeout)
    if provider == "groq":
        return GroqClient(settings.model_name, settings.groq_api_key, settings.timeout)
    if provider == "mock":
        return MockClient(settings.model_name, settings.timeout)
    raise LLMUnavailableError(f"Unknown LLM provider '{settings.provider}'. Use ollama, gemini, groq or mock.")
