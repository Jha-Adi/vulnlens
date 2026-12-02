"""M5: JSON extraction/repair, normalisation, retry, majority vote, prompt content."""
from __future__ import annotations

from typing import Optional

import pytest

from config import Settings
from vulnlens.context_builder import build_context
from vulnlens.llm_client import LLMClient
from vulnlens.reasoning import (NOT_VULNERABLE, VULNERABLE, Judgement, build_prompt, extract_json_object,
                                judge_once, majority_vote, normalize_judgement, reason)

GOOD = ('{"verdict": "VULNERABLE", "cwe": 89, "source_line": 12, "sink_line": 15, "sanitizer_line": null, '
        '"tainted_variable": "user_id", "explanation": "x", "confidence_self": 0.8}')


@pytest.mark.parametrize("text", [
    GOOD,
    f"```json\n{GOOD}\n```",
    f"Sure! Here is my answer:\n{GOOD}\nHope this helps.",
    f"```\n{GOOD}\n```",
])
def test_extracts_plain_fenced_and_wrapped_json(text):
    obj = extract_json_object(text)
    assert obj is not None and obj["cwe"] == 89 and obj["sink_line"] == 15


def test_repairs_common_mistakes():
    trailing = '{"verdict": "NOT_VULNERABLE", "cwe": 78, "sink_line": 8,}'
    pythonish = "{'verdict': 'VULNERABLE', 'cwe': 22, 'sanitizer_line': None, 'ok': True}"
    truncated = '{"verdict": "VULNERABLE", "cwe": 502, "explanation": "pickle on a cookie'
    assert extract_json_object(trailing)["sink_line"] == 8
    assert extract_json_object(pythonish)["sanitizer_line"] is None
    assert extract_json_object(truncated)["cwe"] == 502


@pytest.mark.parametrize("text", ["", "I think it is vulnerable.", "{not json at all", "[1, 2, 3]"])
def test_unparseable_returns_none(text):
    assert extract_json_object(text) is None


def test_normalisation_handles_variants(make_candidate):
    cand = make_candidate(cwe=89)
    j = normalize_judgement({"verdict": "not vulnerable", "cwe": "CWE-89", "source_line": "line 12",
                             "sink_line": 15.0, "sanitizer_line": "null", "tainted_variable": "`uid`",
                             "confidence_self": "85%"}, cand, "raw")
    assert j.verdict == NOT_VULNERABLE and j.cwe == 89 and j.source_line == 12 and j.sink_line == 15
    assert j.sanitizer_line is None and j.tainted_variable == "uid" and j.confidence_self == pytest.approx(0.85)
    unsure = normalize_judgement({"verdict": "UNSURE", "confidence_self": 0.9}, cand, "raw")
    assert unsure.verdict == VULNERABLE and unsure.confidence_self <= 0.5


class ScriptedLLM(LLMClient):
    """Returns pre-set replies in order (to test retry and fallback)."""

    provider = "scripted"

    def __init__(self, replies: list[str]) -> None:
        super().__init__("scripted")
        self.replies, self.prompts = list(replies), []

    def _generate(self, prompt, *, system, temperature, seed, json_mode) -> str:
        self.prompts.append(prompt)
        return self.replies.pop(0) if self.replies else "garbage"


def test_retry_once_with_json_reminder(make_candidate):
    llm = ScriptedLLM(["Sorry, here's prose only.", GOOD])
    j = judge_once(llm, "PROMPT", make_candidate(cwe=89), 0.0, seed=0)
    assert j.parse_ok and j.retried and j.cwe == 89
    assert "REMINDER" in llm.prompts[1]


def test_fallback_after_second_failure(make_candidate):
    j = judge_once(ScriptedLLM(["nope", "still nope"]), "PROMPT", make_candidate(line=7), 0.0, seed=0)
    assert not j.parse_ok and j.verdict == VULNERABLE      # finding is kept, never hidden
    assert j.source_line is None and j.sink_line is None and j.cwe is None and j.confidence_self == 0.0


def _j(verdict: str, ok: bool = True) -> Judgement:
    return Judgement(verdict, 78, None, 1, None, None, "", 0.5, parse_ok=ok)


def test_majority_vote_and_tie_break():
    v, rep, votes = majority_vote([_j(VULNERABLE), _j(NOT_VULNERABLE), _j(NOT_VULNERABLE)])
    assert v == NOT_VULNERABLE and votes == {VULNERABLE: 1, NOT_VULNERABLE: 2}
    v, _, _ = majority_vote([_j(VULNERABLE), _j(NOT_VULNERABLE)])
    assert v == VULNERABLE  # tie -> conservative
    v, rep, _ = majority_vote([_j(VULNERABLE, ok=False), _j(VULNERABLE, ok=True)])
    assert rep.parse_ok  # prefer a parsed run as representative


def test_prompt_contains_required_parts(make_candidate):
    src = "from flask import request\nimport os\n\ndef f():\n    h = request.args['h']\n    os.system('ping ' + h)\n"
    cand = make_candidate(line=6, cwe=78, file="demo.py")
    prompt = build_prompt(cand, build_context(src, 6, "demo.py"))
    for part in ("possible CWE-78 at line 6", "OS Command Injection", "CANDIDATE CWES", "Vulnerable:",
                 "Fixed:", "# <-- SINK (static tool)", "Is there a check or sanitiser",
                 '"verdict"', "confidence_self"):
        assert part in prompt, part


def test_reason_runs_k_times_with_mock(make_candidate):
    src = "from flask import request\nimport os\n\ndef f():\n    h = request.args['h']\n    os.system('ping ' + h)\n"
    from vulnlens.llm_client import MockClient
    settings = Settings(provider="mock", k=3)
    res = reason(MockClient("mock"), make_candidate(line=6, cwe=78), build_context(src, 6, "demo.py"), settings)
    assert len(res.runs) == 3 and all(r.parse_ok for r in res.runs)
    assert res.verdict == VULNERABLE and res.representative.source_line == 5
