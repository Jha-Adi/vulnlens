"""M6 signals + confidence formula, M7 severity rules."""
from __future__ import annotations

import math

import pytest

from config import CalibrationWeights
from vulnlens.reasoning import NOT_VULNERABLE, VULNERABLE, Judgement, ReasoningResult
from vulnlens.severity import severity_rules
from vulnlens.validation import (agreement, calibrate, compute_signals, confidence, evidence_validity,
                                 self_consistency, tool_confidence)

LINES = [
    "from flask import request",                     # 1
    "import os",                                     # 2
    "def ping():",                                   # 3
    "    host = request.args.get('host')",           # 4
    "    if not ok(host):",                          # 5
    "        return 'bad'",                          # 6
    "    os.system('ping ' + host)",                 # 7
]


def judgement(verdict=VULNERABLE, cwe=78, src=4, sink=7, san=None, var="host") -> Judgement:
    return Judgement(verdict, cwe, src, sink, san, var, "x", 0.8)


def test_evidence_all_valid(make_candidate):
    E, checks = evidence_validity(judgement(), make_candidate(line=7), LINES)
    assert E == 1.0
    assert [c.passed for c in checks] == [True, True, True, None]   # sanitiser not cited -> n/a


def test_evidence_hallucinated_lines_and_variable(make_candidate):
    E, checks = evidence_validity(judgement(src=40, var="payload"), make_candidate(line=7), LINES)
    # source outside file: fail, sink ok: pass, variable not on cited lines: fail
    assert E == pytest.approx(1 / 3)


def test_evidence_sink_tolerance_and_sanitiser(make_candidate):
    E, _ = evidence_validity(judgement(sink=6, san=5), make_candidate(line=7), LINES)   # within +/- 1
    assert E == 1.0
    E, checks = evidence_validity(judgement(sink=3), make_candidate(line=7), LINES)     # 4 lines off
    assert [c.passed for c in checks] == [True, False, True, None]
    assert E == pytest.approx(2 / 3)


def test_evidence_vulnerable_without_citations_scores_low(make_candidate):
    E, _ = evidence_validity(judgement(src=None, var=None, sink=None), make_candidate(line=7), LINES)
    assert E == 0.0


def test_agreement_consistency_and_prior(make_candidate):
    assert agreement(judgement(cwe=78), make_candidate(cwe=78)) == 1.0
    assert agreement(judgement(cwe=77), make_candidate(cwe=78)) == 0.0
    runs = [judgement(), judgement(), judgement(verdict=NOT_VULNERABLE)]
    assert self_consistency(runs, VULNERABLE) == pytest.approx(2 / 3)
    assert [tool_confidence(make_candidate(confidence=c)) for c in ("LOW", "MEDIUM", "HIGH")] == [0.3, 0.6, 0.9]


def test_confidence_formula_matches_sigmoid():
    w = CalibrationWeights(w_E=2.0, w_A=1.0, w_S=1.5, w_P=0.5, b=-2.5)
    z = 2.0 * 1.0 + 1.0 * 1.0 + 1.5 * (2 / 3) + 0.5 * 0.9 - 2.5
    assert calibrate(1.0, 1.0, 2 / 3, 0.9, w) == pytest.approx(1 / (1 + math.exp(-z)))
    assert 0.0 < calibrate(0, 0, 0, 0, w) < calibrate(1, 1, 1, 1, w) < 1.0


def test_weak_evidence_stays_below_tau_with_default_weights(make_candidate):
    """Report rule: weak evidence -> low confidence (shown, but not confirmed)."""
    w = CalibrationWeights()
    weak = calibrate(1 / 3, 1.0, 2 / 3, 0.9, w)
    strong = calibrate(1.0, 1.0, 2 / 3, 0.3, w)
    assert weak < 0.6 <= strong


def test_not_vulnerable_uses_inverted_tool_prior(make_candidate):
    runs = [judgement(verdict=NOT_VULNERABLE, san=5)] * 3
    res = ReasoningResult(runs=runs, verdict=NOT_VULNERABLE, representative=runs[0])
    sig = compute_signals(res, make_candidate(line=7, confidence="HIGH"), LINES)
    assert sig.P == 0.9 and sig.P_used == pytest.approx(0.1)
    assert confidence(sig, CalibrationWeights()) > 0.6     # confident that the code is safe


@pytest.mark.parametrize("cwe, vuln, external, san, conf, expected", [
    (78, True, False, False, 0.9, "High"),        # base
    (22, True, False, False, 0.9, "Medium"),
    (89, True, True, False, 0.9, "Critical"),     # +1 external, no sanitiser
    (22, True, True, False, 0.9, "High"),
    (502, True, False, True, 0.9, "Medium"),      # -1 sanitiser
    (78, True, False, False, 0.4, "Medium"),      # -1 low confidence
    (78, True, True, False, 0.4, "High"),         # +1 and -1
    (22, True, False, True, 0.3, "Low"),          # one -1 step only
    (78, False, True, False, 0.9, "Info"),        # judged safe
])
def test_severity_rules(cwe, vuln, external, san, conf, expected):
    assert severity_rules(cwe, vuln, external, san, conf).level == expected
