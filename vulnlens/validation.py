"""M6 - Evidence validation and confidence scoring.

Four signals in [0, 1]:

* **E** evidence validity - do the lines and variable the LLM cited really exist / match?
* **A** agreement - does the LLM's CWE equal the static tool's CWE?
* **S** self-consistency - share of the k runs that agree with the majority verdict
* **P** tool prior - Bandit's own confidence (LOW/MEDIUM/HIGH -> 0.3/0.6/0.9)

Confidence ``c = sigmoid(w_E*E + w_A*A + w_S*S + w_P*P + b)``. The weights are
hand-set in ``config.py``; in the full version they are learned with logistic
regression on a validation set. ``c`` is the confidence in the *reported
verdict*: for NOT_VULNERABLE it is the confidence that the code is safe, so the
tool prior is used as (1 - P) in that case. No finding is ever dropped.
"""
from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from config import CalibrationWeights

from .reasoning import NOT_VULNERABLE, Judgement, ReasoningResult
from .static_analysis import Candidate

TOOL_CONFIDENCE = {"LOW": 0.3, "MEDIUM": 0.6, "HIGH": 0.9}


@dataclass
class EvidenceCheck:
    name: str
    passed: Optional[bool]  # None = not applicable
    detail: str


@dataclass
class Signals:
    E: float
    A: float
    S: float
    P: float
    P_used: float
    checks: list[EvidenceCheck] = field(default_factory=list)

    @property
    def evidence_fully_valid(self) -> bool:
        return self.E >= 0.999

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _line_exists(lines: list[str], n: Optional[int]) -> bool:
    return n is not None and 1 <= n <= len(lines) and bool(lines[n - 1].strip())


def _mentions(text: str, var: str) -> bool:
    """Does identifier ``var`` (or its last dotted part) appear in ``text``?"""
    names = {var, var.split(".")[-1]}
    return any(re.search(rf"(?<![\w]){re.escape(n)}(?![\w])", text) for n in names if n)


def evidence_validity(judgement: Judgement, candidate: Candidate, lines: list[str]) -> tuple[float, list[EvidenceCheck]]:
    """E: fraction of applicable evidence checks that pass."""
    checks: list[EvidenceCheck] = []
    claims_vuln = judgement.verdict != NOT_VULNERABLE

    # 1. cited source line exists (required when the model claims a vulnerability)
    if judgement.source_line is not None:
        ok = _line_exists(lines, judgement.source_line)
        checks.append(EvidenceCheck("source line exists", ok,
                                    f"line {judgement.source_line}" + ("" if ok else " is outside the file or blank")))
    elif claims_vuln:
        checks.append(EvidenceCheck("source line exists", False, "VULNERABLE verdict cites no source line"))
    else:
        checks.append(EvidenceCheck("source line exists", None, "not cited (not needed for a safe verdict)"))

    # 2. cited sink line is the static candidate's line (+/- 1)
    sink = judgement.sink_line
    ok = sink is not None and abs(sink - candidate.line) <= 1 and _line_exists(lines, sink)
    checks.append(EvidenceCheck("sink matches static alert", ok,
                                f"cited {sink}, static tool flagged {candidate.line}"))

    # 3. tainted variable really appears on the cited lines
    var = judgement.tainted_variable
    if var:
        cited = [n for n in (judgement.source_line, judgement.sink_line) if _line_exists(lines, n)]
        ok = any(_mentions(lines[n - 1], var) for n in cited)
        checks.append(EvidenceCheck("tainted variable on cited lines", ok,
                                    f"'{var}' {'found' if ok else 'not found'} on lines {cited or 'none'}"))
    elif claims_vuln:
        checks.append(EvidenceCheck("tainted variable on cited lines", False, "no tainted variable named"))
    else:
        checks.append(EvidenceCheck("tainted variable on cited lines", None, "not cited"))

    # 4. cited sanitiser line exists
    if judgement.sanitizer_line is not None:
        ok = _line_exists(lines, judgement.sanitizer_line)
        checks.append(EvidenceCheck("sanitiser line exists", ok, f"line {judgement.sanitizer_line}"))
    else:
        checks.append(EvidenceCheck("sanitiser line exists", None, "no sanitiser cited"))

    applicable = [c for c in checks if c.passed is not None]
    score = sum(1 for c in applicable if c.passed) / len(applicable) if applicable else 0.0
    return score, checks


def agreement(judgement: Judgement, candidate: Candidate) -> float:
    """A: 1 if the LLM names the same CWE as the static tool, else 0."""
    return 1.0 if judgement.cwe == candidate.cwe else 0.0


def self_consistency(runs: list[Judgement], verdict: str) -> float:
    """S: fraction of runs that agree with the majority verdict."""
    return sum(1 for r in runs if r.verdict == verdict) / len(runs) if runs else 0.0


def tool_confidence(candidate: Candidate) -> float:
    """P: the static tool's own confidence mapped to a number."""
    return TOOL_CONFIDENCE.get(candidate.confidence.upper(), 0.3)


def sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def calibrate(E: float, A: float, S: float, P: float, weights: CalibrationWeights) -> float:
    """c = sigmoid(w_E*E + w_A*A + w_S*S + w_P*P + b)."""
    z = weights.w_E * E + weights.w_A * A + weights.w_S * S + weights.w_P * P + weights.b
    return sigmoid(z)


def compute_signals(reasoning: ReasoningResult, candidate: Candidate, lines: list[str]) -> Signals:
    """Compute E, A, S, P for the majority answer."""
    rep = reasoning.representative
    E, checks = evidence_validity(rep, candidate, lines)
    A = agreement(rep, candidate)
    S = self_consistency(reasoning.runs, reasoning.verdict)
    P = tool_confidence(candidate)
    P_used = (1.0 - P) if reasoning.verdict == NOT_VULNERABLE else P
    return Signals(E=E, A=A, S=S, P=P, P_used=P_used, checks=checks)


def confidence(signals: Signals, weights: CalibrationWeights) -> float:
    """Confidence in the reported verdict."""
    return calibrate(signals.E, signals.A, signals.S, signals.P_used, weights)
