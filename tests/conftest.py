"""Shared fixtures. Every test runs offline with the mock provider."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import Settings  # noqa: E402
from vulnlens.static_analysis import Candidate  # noqa: E402

SAMPLES = ROOT / "samples"


@pytest.fixture
def mock_settings() -> Settings:
    return Settings(provider="mock", k=3, tau=0.6, generate_fixes=True)


@pytest.fixture
def make_candidate():
    def _make(line: int = 5, cwe: int = 78, rule_id: str = "B602", confidence: str = "HIGH",
              severity: str = "HIGH", file: str = "x.py") -> Candidate:
        return Candidate(file=file, line=line, rule_id=rule_id, test_name="t", cwe=cwe, severity=severity,
                         confidence=confidence, code_snippet="", message="msg")
    return _make
