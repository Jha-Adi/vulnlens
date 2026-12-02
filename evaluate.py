"""Evaluation: Static-only vs LLM-only vs full VulnLens on the bundled samples.

Each sample is analysed ONCE with the full pipeline; the three configurations
are different decision rules over the same run, so they are directly comparable:

1. Static-only   - every static candidate counts as a positive
2. LLM-only      - the LLM's majority verdict (VULNERABLE) with no validation
3. Full VulnLens - VULNERABLE *and* calibrated confidence >= tau

Usage:
    python evaluate.py --provider mock
    python evaluate.py --provider ollama --k 3
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from statistics import mean
from typing import Any, Callable, Optional

from config import PROVIDERS, Settings
from vulnlens.llm_client import LLMUnavailableError, get_llm
from vulnlens.pipeline import AnalysisResult, Finding, analyze_file
from vulnlens.static_analysis import StaticToolError

ROOT = Path(__file__).resolve().parent
SAMPLES_DIR = ROOT / "samples"
RESULTS_DIR = ROOT / "results"

CONFIGS = ("Static-only", "LLM-only verdict", "Full VulnLens")


@dataclass
class ConfigMetrics:
    name: str
    tp: int
    fp: int
    fn: int
    cwe_correct: int
    evidence_valid_rate: Optional[float]
    fix_verified_rate: Optional[float]
    fixes: str
    avg_time: float

    @property
    def precision(self) -> Optional[float]:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> Optional[float]:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def f1(self) -> Optional[float]:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)

    @property
    def cwe_accuracy(self) -> Optional[float]:
        return self.cwe_correct / self.tp if self.tp else None

    def row(self) -> dict[str, Any]:
        def fmt(v: Optional[float]) -> str:
            return "n/a" if v is None else f"{v:.2f}"
        return {
            "Configuration": self.name, "Precision": fmt(self.precision), "Recall": fmt(self.recall),
            "F1": fmt(self.f1), "CWE accuracy": fmt(self.cwe_accuracy),
            "Evidence-valid rate": fmt(self.evidence_valid_rate),
            "Fix-verified rate": fmt(self.fix_verified_rate) + (f" ({self.fixes})" if self.fixes else ""),
            "Avg time/file (s)": f"{self.avg_time:.2f}", "TP": self.tp, "FP": self.fp, "FN": self.fn,
        }


@dataclass
class EvaluationResult:
    metrics: list[ConfigMetrics]
    per_file: list[dict[str, Any]]
    results: list[AnalysisResult] = field(default_factory=list)
    settings: dict[str, Any] = field(default_factory=dict)

    def table(self) -> list[dict[str, Any]]:
        return [m.row() for m in self.metrics]


# --------------------------------------------------------------------------- scoring
def load_labels(path: Path) -> dict[str, list[dict[str, Any]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {k: v for k, v in data.items() if not k.startswith("_")}


def _match(line: int, labels: list[dict[str, Any]], used: set[int]) -> Optional[int]:
    """Index of the vulnerable label this prediction hits (same line +/- 1), if any."""
    options = [(abs(l["line"] - line), i) for i, l in enumerate(labels)
               if l.get("vulnerable") and abs(l["line"] - line) <= 1 and i not in used]
    return min(options)[1] if options else None


def score(predictions: dict[str, list[tuple[int, int, Optional[Finding]]]],
          labels: dict[str, list[dict[str, Any]]]) -> tuple[int, int, int, int, list[Finding]]:
    """predictions: file -> [(line, cwe, finding)]. Returns tp, fp, fn, cwe_correct, true-positive findings."""
    tp = fp = cwe_ok = 0
    hits: list[Finding] = []
    total_vuln = sum(1 for ls in labels.values() for l in ls if l.get("vulnerable"))
    for file, preds in predictions.items():
        used: set[int] = set()
        file_labels = labels.get(file, [])
        for line, cwe, finding in sorted(preds, key=lambda p: p[0]):
            idx = _match(line, file_labels, used)
            if idx is None:
                fp += 1
                continue
            used.add(idx)
            tp += 1
            cwe_ok += int(cwe == file_labels[idx]["cwe"])
            if finding is not None:
                hits.append(finding)
    return tp, fp, total_vuln - tp, cwe_ok, hits


def _rate(values: list[bool]) -> Optional[float]:
    return sum(values) / len(values) if values else None


def compute_metrics(results: dict[str, AnalysisResult], labels: dict[str, list[dict[str, Any]]]) -> list[ConfigMetrics]:
    def preds(select: Callable[[Finding], bool], static_cwe: bool) -> dict[str, list[tuple[int, int, Finding]]]:
        return {name: [(f.candidate.line, f.candidate.cwe if static_cwe else f.reported_cwe, f)
                       for f in r.findings if select(f)] for name, r in results.items()}

    t_static = mean(r.timings.get("static", 0.0) for r in results.values()) if results else 0.0
    t_llm = mean(r.timings.get("static", 0.0) + r.timings.get("context", 0.0) + r.timings.get("llm", 0.0)
                 for r in results.values()) if results else 0.0
    t_full = mean(r.timings.get("total", 0.0) for r in results.values()) if results else 0.0

    out: list[ConfigMetrics] = []
    # 1. static-only: every candidate is a positive
    p = preds(lambda f: True, static_cwe=True)
    tp, fp, fn, ok, _ = score(p, labels)
    out.append(ConfigMetrics(CONFIGS[0], tp, fp, fn, ok, None, None, "", t_static))
    # 2. LLM-only: majority verdict, no validation
    p = preds(lambda f: f.is_vulnerable, static_cwe=False)
    tp, fp, fn, ok, _ = score(p, labels)
    positives = [f for ps in p.values() for (_, _, f) in ps]
    out.append(ConfigMetrics(CONFIGS[1], tp, fp, fn, ok,
                             _rate([f.signals.evidence_fully_valid for f in positives]), None, "", t_llm))
    # 3. full VulnLens: VULNERABLE and confidence >= tau
    p = preds(lambda f: f.confirmed, static_cwe=False)
    tp, fp, fn, ok, _ = score(p, labels)
    positives = [f for ps in p.values() for (_, _, f) in ps]
    fixes = [f.fix for f in positives if f.fix and f.fix.attempted]
    out.append(ConfigMetrics(CONFIGS[2], tp, fp, fn, ok,
                             _rate([f.signals.evidence_fully_valid for f in positives]),
                             _rate([fx.verified for fx in fixes]),
                             f"{sum(fx.verified for fx in fixes)}/{len(fixes)}" if fixes else "", t_full))
    return out


# --------------------------------------------------------------------------- running
def run_evaluation(settings: Settings, samples_dir: Path = SAMPLES_DIR, labels_path: Optional[Path] = None,
                   progress: Optional[Callable[[str, int, int], None]] = None) -> EvaluationResult:
    """Analyse every labelled sample once and score the three configurations."""
    labels = load_labels(labels_path or samples_dir / "labels.json")
    llm = get_llm(settings)
    results: dict[str, AnalysisResult] = {}
    names = sorted(labels)
    for i, name in enumerate(names):
        if progress:
            progress(name, i, len(names))
        path = samples_dir / name
        if not path.exists():
            logging.warning("labelled file %s not found - skipped", path)
            continue
        results[name] = analyze_file(path, settings, llm, display_name=f"samples/{name}")
    if progress:
        progress("done", len(names), len(names))

    per_file = []
    for name, r in results.items():
        s = r.summary()
        per_file.append({
            "File": name, "Static alerts": s["static_alerts"], "LLM says vulnerable": s["llm_vulnerable"],
            "VulnLens confirmed": s["confirmed"],
            "Truly vulnerable (labels)": sum(1 for l in labels[name] if l.get("vulnerable")),
            "Fixes verified": f"{s['fixes_verified']}/{s['fixes_attempted']}",
            "Time (s)": round(r.timings.get("total", 0.0), 2),
        })
    return EvaluationResult(compute_metrics(results, labels), per_file, list(results.values()), settings.public_dict())


def format_markdown(ev: EvaluationResult) -> str:
    rows = ev.table()
    cols = list(rows[0].keys())
    s = ev.settings
    lines = [
        "# VulnLens evaluation",
        "",
        f"Generated {datetime.now():%Y-%m-%d %H:%M} | provider `{s.get('provider')}` | model `{s.get('model')}` | "
        f"k = {s.get('k')} | tau = {s.get('tau')} | samples: {len(ev.per_file)} files",
        "",
        "| " + " | ".join(cols) + " |",
        "|" + "|".join("---" for _ in cols) + "|",
    ]
    lines += ["| " + " | ".join(str(r[c]) for c in cols) + " |" for r in rows]
    lines += ["", "## Per file", ""]
    pcols = list(ev.per_file[0].keys()) if ev.per_file else []
    if pcols:
        lines += ["| " + " | ".join(pcols) + " |", "|" + "|".join("---" for _ in pcols) + "|"]
        lines += ["| " + " | ".join(str(r[c]) for c in pcols) + " |" for r in ev.per_file]
    lines += ["", "Notes:",
              "- All three configurations score the same single run; they differ only in the decision rule.",
              "- A prediction is a true positive if it lands within 1 line of a label marked vulnerable.",
              "- Evidence-valid rate = share of reported positives whose cited evidence passes every check (E = 1).",
              "- Results from the `mock` provider only show that the pipeline works; they are not LLM results."]
    return "\n".join(lines) + "\n"


def format_console(ev: EvaluationResult) -> str:
    rows = ev.table()
    cols = list(rows[0].keys())
    widths = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in cols}
    sep = "+".join("-" * (widths[c] + 2) for c in cols)
    out = [" | ".join(c.ljust(widths[c]) for c in cols), sep]
    out += [" | ".join(str(r[c]).ljust(widths[c]) for c in cols) for r in rows]
    return "\n".join(out)


def save(ev: EvaluationResult, out_dir: Path = RESULTS_DIR) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path, md_path = out_dir / "metrics.csv", out_dir / "metrics.md"
    rows = ev.table()
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    md_path.write_text(format_markdown(ev), encoding="utf-8")
    return csv_path, md_path


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate Static-only vs LLM-only vs full VulnLens")
    parser.add_argument("--provider", choices=PROVIDERS)
    parser.add_argument("--model")
    parser.add_argument("--k", type=int)
    parser.add_argument("--tau", type=float)
    parser.add_argument("--no-fix", action="store_true", help="skip fix generation (faster with real LLMs)")
    parser.add_argument("--no-import-alerts", action="store_true", help="drop Bandit import-only alerts")
    parser.add_argument("--samples", type=Path, default=SAMPLES_DIR)
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--out", type=Path, default=RESULTS_DIR)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except AttributeError:  # pragma: no cover
        pass
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env(provider=args.provider, model=args.model, k=args.k, tau=args.tau,
                                 generate_fixes=False if args.no_fix else None,
                                 include_import_alerts=False if args.no_import_alerts else None)
    print(f"Evaluating on {args.samples} | provider={settings.provider} model={settings.model_name} "
          f"k={settings.k} tau={settings.tau}")

    def show(name: str, i: int, n: int) -> None:
        if name != "done":
            print(f"  [{i + 1}/{n}] {name}", flush=True)

    try:
        ev = run_evaluation(settings, args.samples, args.labels, progress=show)
    except (LLMUnavailableError, StaticToolError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    print()
    print(format_console(ev))
    csv_path, md_path = save(ev, args.out)
    print(f"\nSaved {csv_path} and {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
