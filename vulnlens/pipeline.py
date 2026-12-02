"""Algorithm 1 - VulnLens analysis of a file F (report section 4.4).

    C <- merge(static_tools(F))
    for each x in C:
        ctx <- slice(source(x)..sink(x)); kb <- cwe_text(x) + example
        Y <- [LLM(prompt(ctx, kb, x)) for i in 1..k]; y <- majority(Y)
        c <- calibrate(valid_lines(y), agree(y, x), consistency(Y), P)
        sev <- severity_rules(y.cwe, reachability(ctx), c)
        if y is VULNERABLE and c >= tau: fix <- LLM(fix_prompt); recheck(fix)
        report(x, y, c, sev, fix)
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from config import Settings

from .context_builder import CodeContext, build_context
from .llm_client import LLMClient, get_llm
from .reasoning import VULNERABLE, ReasoningResult, reason
from .remediation import FixResult, generate_fix
from .severity import SeverityResult, reachability, severity_rank, severity_rules
from .static_analysis import Candidate, run_static_tools
from .validation import Signals, compute_signals, confidence

log = logging.getLogger("vulnlens.pipeline")

ProgressFn = Callable[[str, int, int], None]

STATUS_CONFIRMED = "Confirmed vulnerable"
STATUS_LOW_CONF = "Possible (low confidence)"
STATUS_SAFE = "Judged safe"
STATUS_SAFE_LOW = "Probably safe (low confidence)"


@dataclass
class Finding:
    """Everything VulnLens knows about one static candidate."""

    candidate: Candidate
    context: CodeContext
    reasoning: ReasoningResult
    signals: Signals
    confidence: float
    severity: SeverityResult
    tau: float
    fix: Optional[FixResult] = None
    id: str = ""

    @property
    def verdict(self) -> str:
        return self.reasoning.verdict

    @property
    def is_vulnerable(self) -> bool:
        return self.verdict == VULNERABLE

    @property
    def confirmed(self) -> bool:
        """VULNERABLE with confidence >= tau: what full VulnLens reports as a positive."""
        return self.is_vulnerable and self.confidence >= self.tau

    @property
    def status(self) -> str:
        if self.is_vulnerable:
            return STATUS_CONFIRMED if self.confidence >= self.tau else STATUS_LOW_CONF
        return STATUS_SAFE if self.confidence >= self.tau else STATUS_SAFE_LOW

    @property
    def reported_cwe(self) -> int:
        """The LLM's CWE if it gave one, else the static tool's."""
        return self.reasoning.representative.cwe or self.candidate.cwe

    def to_dict(self) -> dict[str, Any]:
        rep = self.reasoning.representative
        return {
            "id": self.id,
            "file": self.candidate.file,
            "line": self.candidate.line,
            "cwe": self.reported_cwe,
            "status": self.status,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 4),
            "severity": self.severity.level,
            "severity_reasons": self.severity.reasons,
            "static": self.candidate.to_dict(),
            "llm": {
                "verdict": self.verdict,
                "votes": self.reasoning.votes,
                "cwe": rep.cwe,
                "source_line": rep.source_line,
                "sink_line": rep.sink_line,
                "sanitizer_line": rep.sanitizer_line,
                "tainted_variable": rep.tainted_variable,
                "explanation": rep.explanation,
                "confidence_self": rep.confidence_self,
            },
            "runs": [{k: v for k, v in r.to_dict().items() if k != "raw"} for r in self.reasoning.runs],
            "signals": self.signals.to_dict(),
            "context": self.context.to_dict(),
            "fix": self.fix.to_dict() if self.fix else None,
        }


@dataclass
class AnalysisResult:
    """Result for one file."""

    file: str
    source: str
    findings: list[Finding] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    settings: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def static_alerts(self) -> int:
        return len(self.findings)

    @property
    def confirmed(self) -> list[Finding]:
        return [f for f in self.findings if f.confirmed]

    def summary(self) -> dict[str, Any]:
        fixes = [f.fix for f in self.findings if f.fix and f.fix.attempted]
        return {
            "static_alerts": self.static_alerts,
            "llm_vulnerable": sum(f.is_vulnerable for f in self.findings),
            "confirmed": len(self.confirmed),
            "low_confidence": sum(f.is_vulnerable and not f.confirmed for f in self.findings),
            "judged_safe": sum(not f.is_vulnerable for f in self.findings),
            "fixes_attempted": len(fixes),
            "fixes_verified": sum(f.verified for f in fixes),
        }


def rank_findings(findings: list[Finding]) -> list[Finding]:
    """Rank by severity (desc), then confidence in a vulnerability (desc), then line."""
    def key(f: Finding) -> tuple:
        vuln_conf = f.confidence if f.is_vulnerable else 0.0
        return (-severity_rank(f.severity.level), -vuln_conf, f.candidate.line)
    ranked = sorted(findings, key=key)
    for i, f in enumerate(ranked, start=1):
        f.id = f"F{i}"
    return ranked


def analyze_candidate(x: Candidate, source: str, lines: list[str], llm: LLMClient,
                      settings: Settings, timings: dict[str, float]) -> Finding:
    """Body of the Algorithm 1 loop for one candidate."""
    t0 = time.perf_counter()
    ctx = build_context(source, x.line, x.file, settings.context_char_budget)        # slice + kb (in prompt)
    t1 = time.perf_counter()
    y = reason(llm, x, ctx, settings)                                                # Y, majority(Y)
    t2 = time.perf_counter()
    signals = compute_signals(y, x, lines)                                           # E, A, S, P
    c = confidence(signals, settings.weights)                                        # calibrate(...)
    rep = y.representative
    external, _ = reachability(ctx, lines, rep.source_line)
    sev = severity_rules(rep.cwe or x.cwe, y.verdict == VULNERABLE, external,
                         rep.sanitizer_line is not None, c)
    t3 = time.perf_counter()
    fix = None
    if settings.generate_fixes and y.verdict == VULNERABLE and c >= settings.tau:
        fix = generate_fix(llm, x, ctx, rep, source, settings)                       # fix + recheck
    t4 = time.perf_counter()
    for key, value in (("context", t1 - t0), ("llm", t2 - t1), ("validation", t3 - t2), ("fix", t4 - t3)):
        timings[key] = timings.get(key, 0.0) + value
    return Finding(candidate=x, context=ctx, reasoning=y, signals=signals, confidence=c, severity=sev,
                   tau=settings.tau, fix=fix)


def analyze_file(path: str | Path, settings: Optional[Settings] = None, llm: Optional[LLMClient] = None,
                 progress: Optional[ProgressFn] = None, display_name: Optional[str] = None) -> AnalysisResult:
    """Run the full VulnLens pipeline on one Python file."""
    settings = settings or Settings.from_env()
    llm = llm or get_llm(settings)
    path = Path(path)
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    name = display_name or str(path)
    timings: dict[str, float] = {}
    started = time.perf_counter()

    if progress:
        progress("static analysis", 0, 1)
    candidates = run_static_tools(path, include_import_alerts=settings.include_import_alerts,
                                  use_semgrep=settings.use_semgrep, semgrep_config=settings.semgrep_config)
    for cand in candidates:
        cand.file = name
    timings["static"] = time.perf_counter() - started

    findings: list[Finding] = []
    for i, x in enumerate(candidates):
        if progress:
            progress(f"judging line {x.line} (CWE-{x.cwe}, {x.rule_id})", i, len(candidates))
        findings.append(analyze_candidate(x, source, lines, llm, settings, timings))
    if progress:
        progress("done", len(candidates), max(len(candidates), 1))

    timings["total"] = time.perf_counter() - started
    result = AnalysisResult(file=name, source=source, findings=rank_findings(findings), timings=timings,
                            settings=settings.public_dict())
    s = result.summary()
    log.info("%s: %d static alerts -> %d confirmed, %d low-confidence, %d judged safe | "
             "time %.2fs (static %.2fs, LLM %.2fs, fixes %.2fs)", name, s["static_alerts"], s["confirmed"],
             s["low_confidence"], s["judged_safe"], timings["total"], timings.get("static", 0),
             timings.get("llm", 0), timings.get("fix", 0))
    return result
