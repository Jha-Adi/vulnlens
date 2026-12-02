"""M5 - LLM reasoning: prompt building, strict-JSON parsing and k-run majority vote.

The LLM never detects bugs on its own here: it judges one static-analysis
candidate at a time and must answer with strict JSON naming the source, sink,
sanitiser and tainted variable, so that M6 can check its evidence.
"""
from __future__ import annotations

import ast
import json
import logging
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from config import Settings

from .context_builder import CodeContext
from .knowledge import candidate_cwes, cwe_text, example_pair
from .llm_client import LLMClient, LLMError, LLMUnavailableError
from .static_analysis import Candidate

log = logging.getLogger(__name__)

VULNERABLE = "VULNERABLE"
NOT_VULNERABLE = "NOT_VULNERABLE"

SYSTEM_PROMPT = (
    "You are a meticulous software security code reviewer. You judge ONE static-analysis alert at a time. "
    "Judge only the code shown and do not invent code that is not there. "
    "Answer with a single JSON object and nothing else."
)

JUDGE_TEMPLATE = """TASK: Static analyser rule {rule_id} ({test_name}, tool: {tool}) reported a possible CWE-{cwe} at line {line} of {filename}:
    {snippet}
Tool message: {message}
Decide whether this alert is a REAL, exploitable vulnerability or a false positive.

CWE INFORMATION:
{kb}

CANDIDATE CWES: {candidates}

EXAMPLE (one vulnerable/fixed pair for CWE-{cwe}):
{example}

CODE (file {filename}, {scope}). Numbers on the left are the ORIGINAL line numbers. The flagged line is marked "# <-- SINK (static tool)"; likely untrusted-input lines are marked "# <-- SOURCE":
```
{code}
```
LIKELY SOURCES:
{sources}
CALL SITES OF THIS FUNCTION ELSEWHERE IN THE FILE:
{call_sites}

STEPS:
1. Where does the data at the sink come from? Give the source line.
2. Is there a check or sanitiser on the path from source to sink? If yes, give its line number.
3. Can an attacker-controlled value reach the sink unchecked?

RESPOND with ONLY this JSON object (no markdown, no text before or after it):
{{"verdict": "VULNERABLE" or "NOT_VULNERABLE", "cwe": <integer CWE id>, "source_line": <int or null>, "sink_line": <int>, "sanitizer_line": <int or null>, "tainted_variable": "<variable name or null>", "explanation": "<2-3 sentences>", "confidence_self": <number between 0.0 and 1.0>}}
Use the original line numbers from the left margin."""

JSON_REMINDER = (
    "\n\nREMINDER: your previous reply was not valid JSON. Reply with ONLY one JSON object with the keys "
    "verdict, cwe, source_line, sink_line, sanitizer_line, tainted_variable, explanation, confidence_self. "
    "No markdown fences, no prose."
)


@dataclass
class Judgement:
    """One LLM answer, normalised."""

    verdict: str
    cwe: Optional[int]
    source_line: Optional[int]
    sink_line: Optional[int]
    sanitizer_line: Optional[int]
    tainted_variable: Optional[str]
    explanation: str
    confidence_self: float
    raw: str = ""
    parse_ok: bool = True
    retried: bool = False
    error: Optional[str] = None

    @property
    def is_vulnerable(self) -> bool:
        return self.verdict == VULNERABLE

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def fallback(cls, candidate: Candidate, raw: str = "", error: str = "") -> "Judgement":
        """Safe default when the model gives no usable answer: keep the static alert, cite no evidence.

        The finding is not hidden; with no cited evidence (no lines, no CWE) its
        E and A scores, and so its confidence, are low.
        """
        return cls(verdict=VULNERABLE, cwe=None, source_line=None, sink_line=None,
                   sanitizer_line=None, tainted_variable=None,
                   explanation=("The model did not return a usable answer, so the static alert is kept "
                                "unconfirmed." + (f" ({error})" if error else "")),
                   confidence_self=0.0, raw=raw, parse_ok=False, error=error or "unparseable output")


@dataclass
class ReasoningResult:
    """All k runs plus the majority decision for one candidate."""

    runs: list[Judgement]
    verdict: str
    representative: Judgement
    votes: dict[str, int] = field(default_factory=dict)
    prompt: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"verdict": self.verdict, "votes": self.votes,
                "representative": self.representative.to_dict(),
                "runs": [r.to_dict() for r in self.runs]}


# --------------------------------------------------------------------------- prompt
def build_prompt(candidate: Candidate, ctx: CodeContext) -> str:
    """prompt(ctx, kb, x): role is in SYSTEM_PROMPT; this is the user message."""
    if ctx.function_name:
        scope = f"function {ctx.function_name}(), lines {ctx.start_line}-{ctx.end_line}"
    else:
        scope = f"module-level code, lines {ctx.start_line}-{ctx.end_line}"
    sources = "\n".join(f"- line {s.line} [{s.kind}]: {s.text}" for s in ctx.sources) or "- none found"
    calls = "\n".join(f"- line {s.line}: {s.text}" for s in ctx.call_sites) or "- none found"
    return JUDGE_TEMPLATE.format(
        rule_id=candidate.rule_id, test_name=candidate.test_name, tool=candidate.tool, cwe=candidate.cwe,
        line=candidate.line, filename=Path(candidate.file).name, snippet=candidate.code_snippet,
        message=candidate.message or "-", kb=cwe_text(candidate.cwe),
        candidates=", ".join(candidate_cwes(candidate.cwe)), example=example_pair(candidate.cwe),
        scope=scope, code=ctx.numbered_code, sources=sources, call_sites=calls,
    )


# --------------------------------------------------------------------------- JSON parsing
_FENCE = re.compile(r"```(?:json|JSON|javascript)?\s*(.*?)```", re.S)


def _first_balanced_object(text: str) -> Optional[str]:
    """Return the first {...} block, string-aware; closes a truncated object if needed."""
    start = text.find("{")
    if start < 0:
        return None
    depth, quote, escaped = 0, "", False
    for i in range(start, len(text)):
        ch = text[i]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    # truncated output: close what is open
    return text[start:] + (quote or "") + "}" * max(depth, 1)


def _repair(text: str) -> str:
    """Fix the most common small-model JSON mistakes."""
    text = re.sub(r",\s*([}\]])", r"\1", text)                  # trailing commas
    text = re.sub(r"\bNone\b", "null", text)
    text = re.sub(r"\bTrue\b", "true", text)
    text = re.sub(r"\bFalse\b", "false", text)
    return text


def extract_json_object(text: str) -> Optional[dict[str, Any]]:
    """Strip code fences, find the first JSON object and parse it (with light repairs)."""
    if not text or not text.strip():
        return None
    pieces = [m.group(1) for m in _FENCE.finditer(text)] + [text]
    for piece in pieces:
        block = _first_balanced_object(piece)
        if not block:
            continue
        for attempt in (block, _repair(block)):
            try:
                value = json.loads(attempt)
                if isinstance(value, dict):
                    return value
            except json.JSONDecodeError:
                pass
        try:  # single-quoted, Python-style dicts
            pythonish = re.sub(r"\bnull\b", "None", re.sub(r"\btrue\b", "True", re.sub(r"\bfalse\b", "False", block)))
            value = ast.literal_eval(pythonish)
            if isinstance(value, dict):
                return value
        except (ValueError, SyntaxError):
            pass
    return None


def _to_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, (list, tuple)):
        return _to_int(value[0]) if value else None
    match = re.search(r"\d+", str(value))  # no sign: "CWE-89" must give 89, not -89
    return int(match.group()) if match else None


def _to_conf(value: Any) -> float:
    try:
        conf = float(str(value).strip().rstrip("%"))
    except (TypeError, ValueError):
        return 0.5
    if conf > 1.0:
        conf /= 100.0
    return max(0.0, min(1.0, conf))


def _to_var(value: Any) -> Optional[str]:
    if value is None:
        return None
    match = re.search(r"[A-Za-z_][\w.]*", str(value))
    if not match or match.group().lower() in {"null", "none", "n", "na"}:
        return None
    return match.group()


def normalize_verdict(raw: Any) -> tuple[str, bool]:
    """Map free-form verdicts to VULNERABLE / NOT_VULNERABLE. Returns (verdict, was_unsure)."""
    text = str(raw or "").strip().upper().replace("-", "_").replace(" ", "_")
    if isinstance(raw, bool):
        return (VULNERABLE if raw else NOT_VULNERABLE), False
    if "NOT" in text or "SAFE" in text or "FALSE" in text or text in {"NO", "BENIGN"}:
        return NOT_VULNERABLE, False
    if "VULN" in text or text in {"TRUE", "YES", "TRUE_POSITIVE"}:
        return VULNERABLE, False
    return VULNERABLE, True  # "UNSURE"/missing: keep the alert (never hide a finding) with low confidence


def normalize_judgement(obj: dict[str, Any], candidate: Candidate, raw: str) -> Judgement:
    """Turn a parsed dict into a :class:`Judgement`, tolerating common variations."""
    verdict_raw = obj.get("verdict", obj.get("is_vulnerable"))
    verdict, unsure = normalize_verdict(verdict_raw)
    conf = _to_conf(obj.get("confidence_self", obj.get("confidence", 0.5)))
    if unsure:
        conf = min(conf, 0.5)
    sanitizer = obj.get("sanitizer_line", obj.get("check_lines"))
    explanation = str(obj.get("explanation", "")).strip() or "(no explanation given)"
    return Judgement(
        verdict=verdict, cwe=_to_int(obj.get("cwe")), source_line=_to_int(obj.get("source_line")),
        sink_line=_to_int(obj.get("sink_line")), sanitizer_line=_to_int(sanitizer),
        tainted_variable=_to_var(obj.get("tainted_variable")), explanation=explanation,
        confidence_self=conf, raw=raw, parse_ok=True,
    )


# --------------------------------------------------------------------------- running the model
def judge_once(llm: LLMClient, prompt: str, candidate: Candidate, temperature: float,
               seed: Optional[int]) -> Judgement:
    """One LLM call with one retry on invalid JSON; falls back to a safe default."""
    raw = ""
    for attempt in range(2):
        text = prompt if attempt == 0 else prompt + JSON_REMINDER
        try:
            raw = llm.generate(text, system=SYSTEM_PROMPT, temperature=temperature, seed=seed, json_mode=True)
        except LLMUnavailableError:
            raise
        except LLMError as exc:
            log.warning("LLM call failed: %s", exc)
            return Judgement.fallback(candidate, raw, f"LLM error: {exc}")
        obj = extract_json_object(raw)
        if obj is not None:
            judgement = normalize_judgement(obj, candidate, raw)
            judgement.retried = attempt == 1
            return judgement
        log.info("Unparseable LLM output (attempt %d): %r", attempt + 1, raw[:120])
    return Judgement.fallback(candidate, raw, "invalid JSON after retry")


def majority_vote(runs: list[Judgement]) -> tuple[str, Judgement, dict[str, int]]:
    """y <- majority(Y). Ties go to VULNERABLE (conservative: never hide a finding)."""
    counts = Counter(r.verdict for r in runs)
    votes = {VULNERABLE: counts.get(VULNERABLE, 0), NOT_VULNERABLE: counts.get(NOT_VULNERABLE, 0)}
    verdict = VULNERABLE if votes[VULNERABLE] >= votes[NOT_VULNERABLE] else NOT_VULNERABLE
    agreeing = [r for r in runs if r.verdict == verdict]
    representative = next((r for r in agreeing if r.parse_ok), agreeing[0])
    return verdict, representative, votes


def reason(llm: LLMClient, candidate: Candidate, ctx: CodeContext, settings: Settings) -> ReasoningResult:
    """Y <- [LLM(prompt(ctx, kb, x)) for i in 1..k]; y <- majority(Y)."""
    prompt = build_prompt(candidate, ctx)
    k = max(1, int(settings.k))
    runs = [judge_once(llm, prompt, candidate, settings.run_temperature, seed=i) for i in range(k)]
    verdict, representative, votes = majority_vote(runs)
    return ReasoningResult(runs=runs, verdict=verdict, representative=representative, votes=votes, prompt=prompt)
