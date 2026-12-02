"""M7 - Rule-based severity.

Base level per CWE (78/89/502 -> High, 22 -> Medium), then:

* +1 level if the source is clearly external input (request / input() / argv / network)
  and no sanitiser was cited;
* -1 level if a sanitiser is present or the confidence is below 0.5.

NOT_VULNERABLE findings are reported as Info (still shown, never dropped).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Optional

from .context_builder import EXTERNAL_KINDS, CodeContext, classify_source

LEVELS = ["Info", "Low", "Medium", "High", "Critical"]
BASE_SEVERITY = {78: "High", 89: "High", 502: "High", 22: "Medium"}


@dataclass
class SeverityResult:
    level: str
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def reachability(ctx: CodeContext, lines: list[str], source_line: Optional[int]) -> tuple[bool, str]:
    """Is the data at the sink clearly attacker-controlled? Returns (external, description)."""
    if source_line is not None and 1 <= source_line <= len(lines):
        kind = classify_source(lines[source_line - 1])
        if kind in EXTERNAL_KINDS:
            return True, f"{kind} on line {source_line}"
        for site in ctx.call_sites:  # parameter filled from external input at a call site
            if site.external:
                return True, f"{site.kind} at call site line {site.line}"
        return False, f"source on line {source_line} is not direct external input"
    external = ctx.external_sources
    if external:
        return True, f"{external[0].kind} on line {external[0].line}"
    return False, "no external input source found"


def severity_rules(cwe: Optional[int], verdict_vulnerable: bool, external: bool,
                   sanitizer_present: bool, confidence: float) -> SeverityResult:
    """sev <- severity_rules(y.cwe, reachability(ctx), c)."""
    if not verdict_vulnerable:
        return SeverityResult("Info", ["judged NOT_VULNERABLE - shown for transparency"])
    base = BASE_SEVERITY.get(cwe or 0, "Medium")
    index = LEVELS.index(base)
    reasons = [f"base level for CWE-{cwe}: {base}"]
    if external and not sanitizer_present:
        index += 1
        reasons.append("+1: external input reaches the sink with no sanitiser")
    if sanitizer_present or confidence < 0.5:
        index -= 1
        reasons.append("-1: " + ("a sanitiser was cited" if sanitizer_present else f"low confidence ({confidence:.2f})"))
    index = max(1, min(index, len(LEVELS) - 1))  # a vulnerable finding is at least Low
    return SeverityResult(LEVELS[index], reasons)


def severity_rank(level: str) -> int:
    return LEVELS.index(level) if level in LEVELS else 0
