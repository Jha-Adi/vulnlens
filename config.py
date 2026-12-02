"""VulnLens configuration.

Every value can be set in a ``.env`` file (see ``.env.example``) or as an
environment variable. CLI flags and the Streamlit sidebar override them per run,
so nothing here needs editing for a normal demo.
"""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field, replace
from typing import Any

try:  # python-dotenv is optional at import time; the app still works without it
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

#: The four weakness classes this prototype targets.
TARGET_CWES: tuple[int, ...] = (78, 89, 22, 502)

#: Supported LLM back ends (``LLM_PROVIDER``).
PROVIDERS: tuple[str, ...] = ("ollama", "gemini", "groq", "mock")

#: Default model per provider (overridable with LLM_MODEL or <PROVIDER>_MODEL).
DEFAULT_MODELS: dict[str, str] = {
    "ollama": "qwen2.5-coder:7b",
    "gemini": "gemini-2.5-flash",
    "groq": "llama-3.3-70b-versatile",
    "mock": "mock-heuristic-v1",
}


@dataclass(frozen=True)
class CalibrationWeights:
    """Weights of the confidence formula c = sigmoid(w_E*E + w_A*A + w_S*S + w_P*P + b).

    NOTE: these are hand-set for the prototype. In the full version (report
    section 4.4) they are learned with logistic regression on a labelled
    validation set, which also keeps the score calibrated.

    The bias is -3.0 rather than -2.5 so that the report's rule holds: a
    VULNERABLE answer whose evidence mostly fails (E <= 1/3: e.g. a cited line
    that does not exist and a made-up variable) stays below tau = 0.6 unless all
    k runs agree, while fully evidenced findings still score about 0.8 or more.
    Override any weight with VULNLENS_W_E / _W_A / _W_S / _W_P / _BIAS.
    """

    w_E: float = 2.0  # evidence validity
    w_A: float = 1.0  # static tool / LLM CWE agreement
    w_S: float = 1.5  # self-consistency across the k runs
    w_P: float = 0.5  # static tool's own confidence (optional signal)
    b: float = -3.0   # bias

    @classmethod
    def from_env(cls) -> "CalibrationWeights":
        d = cls()
        return cls(w_E=_env_float("VULNLENS_W_E", d.w_E), w_A=_env_float("VULNLENS_W_A", d.w_A),
                   w_S=_env_float("VULNLENS_W_S", d.w_S), w_P=_env_float("VULNLENS_W_P", d.w_P),
                   b=_env_float("VULNLENS_BIAS", d.b))


def _env_str(name: str, default: str = "") -> str:
    value = os.getenv(name)
    return value.strip() if value and value.strip() else default


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, "") or default)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "") or default)
    except ValueError:
        return default


@dataclass
class Settings:
    """All run-time options for one VulnLens analysis."""

    provider: str = "ollama"
    model: str = ""  # empty -> DEFAULT_MODELS[provider]
    ollama_url: str = "http://localhost:11434"
    gemini_api_key: str = ""
    groq_api_key: str = ""
    k: int = 3                      # number of LLM runs per candidate
    temperature: float = 0.7        # used only when k > 1
    tau: float = 0.6                # confidence threshold for "confirmed" + fix generation
    generate_fixes: bool = True
    include_import_alerts: bool = True  # keep Bandit B403/B404 "import pickle/subprocess" alerts
    use_semgrep: bool = False       # optional second static analyser
    semgrep_config: str = "p/python"
    timeout: int = 180              # seconds per LLM request
    context_char_budget: int = 6000
    weights: CalibrationWeights = field(default_factory=CalibrationWeights)

    # ------------------------------------------------------------------ helpers
    @property
    def model_name(self) -> str:
        """The model actually used (explicit value or the provider default)."""
        return self.model or DEFAULT_MODELS.get(self.provider, "")

    @property
    def run_temperature(self) -> float:
        """Sampling temperature: ~0.7 for k > 1 (diverse votes), 0 for a single run."""
        return self.temperature if self.k > 1 else 0.0

    def with_overrides(self, **overrides: Any) -> "Settings":
        """Return a copy with every non-None override applied."""
        clean = {key: value for key, value in overrides.items() if value is not None}
        if "provider" in clean and "model" not in clean:
            clean["model"] = _model_from_env(clean["provider"])
        return replace(self, **clean)

    def public_dict(self) -> dict[str, Any]:
        """Settings without secrets, for reports and the UI."""
        data = asdict(self)
        data.pop("gemini_api_key", None)
        data.pop("groq_api_key", None)
        data["model"] = self.model_name
        return data

    @classmethod
    def from_env(cls, **overrides: Any) -> "Settings":
        """Build settings from environment / .env, then apply overrides."""
        provider = (overrides.get("provider") or _env_str("LLM_PROVIDER", "ollama")).lower()
        settings = cls(
            provider=provider,
            model=_model_from_env(provider),
            ollama_url=_env_str("OLLAMA_URL", "http://localhost:11434").rstrip("/"),
            gemini_api_key=_env_str("GEMINI_API_KEY"),
            groq_api_key=_env_str("GROQ_API_KEY"),
            k=_env_int("VULNLENS_K", 3),
            temperature=_env_float("VULNLENS_TEMPERATURE", 0.7),
            tau=_env_float("VULNLENS_TAU", 0.6),
            generate_fixes=_env_bool("VULNLENS_GENERATE_FIXES", True),
            include_import_alerts=_env_bool("VULNLENS_INCLUDE_IMPORT_ALERTS", True),
            use_semgrep=_env_bool("VULNLENS_USE_SEMGREP", False),
            semgrep_config=_env_str("SEMGREP_CONFIG", "p/python"),
            timeout=_env_int("LLM_TIMEOUT", 180),
            context_char_budget=_env_int("VULNLENS_CONTEXT_BUDGET", 6000),
            weights=CalibrationWeights.from_env(),
        )
        overrides.pop("provider", None)
        return settings.with_overrides(**overrides)


def _model_from_env(provider: str) -> str:
    """LLM_MODEL wins, then <PROVIDER>_MODEL, else the provider default."""
    return (
        _env_str("LLM_MODEL")
        or _env_str(f"{provider.upper()}_MODEL")
        or DEFAULT_MODELS.get(provider, "")
    )
