"""M9 - Reports: JSON and SARIF 2.1.0 export, findings ranked by severity then confidence."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Union

from . import __version__
from .knowledge import get_cwe
from .pipeline import AnalysisResult, Finding, rank_findings
from .severity import severity_rank

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "none"}

Results = Union[AnalysisResult, Iterable[AnalysisResult]]


def _as_list(results: Results) -> list[AnalysisResult]:
    return [results] if isinstance(results, AnalysisResult) else list(results)


def ranked(findings: list[Finding]) -> list[Finding]:
    """Severity first, then confidence (ids F1, F2, ... follow this order)."""
    return rank_findings(findings)


def to_json_dict(results: Results) -> dict[str, Any]:
    """Full machine-readable report."""
    items = _as_list(results)
    return {
        "tool": "VulnLens",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "settings": items[0].settings if items else {},
        "files": [
            {
                "file": r.file,
                "summary": r.summary(),
                "timings_seconds": {k: round(v, 3) for k, v in r.timings.items()},
                "errors": r.errors,
                "findings": [f.to_dict() for f in ranked(r.findings)],
            }
            for r in items
        ],
    }


def _uri(path: str) -> str:
    p = Path(path)
    try:
        p = p.resolve().relative_to(Path.cwd().resolve())
    except ValueError:
        pass
    return p.as_posix()


def to_sarif(results: Results) -> dict[str, Any]:
    """Minimal valid SARIF 2.1.0 log (one run, one rule per CWE)."""
    items = _as_list(results)
    findings = [f for r in items for f in ranked(r.findings)]
    findings.sort(key=lambda f: (-severity_rank(f.severity.level), -(f.confidence if f.is_vulnerable else 0)))

    rule_ids: list[str] = []
    rules: list[dict[str, Any]] = []
    for f in findings:
        rid = f"CWE-{f.reported_cwe}"
        if rid not in rule_ids:
            info = get_cwe(f.reported_cwe)
            rule_ids.append(rid)
            rules.append({
                "id": rid,
                "name": info.name.replace(" ", ""),
                "shortDescription": {"text": info.name},
                "fullDescription": {"text": info.description},
                "helpUri": info.url,
                "help": {"text": info.mitigation},
            })

    sarif_results = []
    for f in findings:
        rep = f.reasoning.representative
        text = (f"[{f.status}] {get_cwe(f.reported_cwe).name} (confidence {f.confidence:.2f}, "
                f"severity {f.severity.level}). {rep.explanation}")
        result: dict[str, Any] = {
            "ruleId": f"CWE-{f.reported_cwe}",
            "ruleIndex": rule_ids.index(f"CWE-{f.reported_cwe}"),
            "kind": "fail" if f.is_vulnerable else "pass",
            "level": SARIF_LEVEL[f.severity.level] if f.is_vulnerable else "none",
            "message": {"text": text},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(f.candidate.file)},
                    "region": {"startLine": max(1, f.candidate.line),
                               "snippet": {"text": f.candidate.code_snippet}},
                }
            }],
            "properties": {
                "verdict": f.verdict,
                "confidence": round(f.confidence, 4),
                "severity": f.severity.level,
                "staticRule": f.candidate.rule_id,
                "staticTool": f.candidate.tool,
                "signals": {k: round(v, 3) for k, v in
                            (("E", f.signals.E), ("A", f.signals.A), ("S", f.signals.S), ("P", f.signals.P))},
                "sourceLine": rep.source_line,
                "sanitizerLine": rep.sanitizer_line,
                "fixVerified": bool(f.fix and f.fix.verified),
            },
        }
        if f.fix and f.fix.patched_code:
            result["properties"]["suggestedFix"] = f.fix.patched_code
        sarif_results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "VulnLens",
                "version": __version__,
                "informationUri": "https://cwe.mitre.org/",
                "rules": rules,
            }},
            "results": sarif_results,
        }],
    }


def write_json(results: Results, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(to_json_dict(results), indent=2), encoding="utf-8")
    return path


def write_sarif(results: Results, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(to_sarif(results), indent=2), encoding="utf-8")
    return path
