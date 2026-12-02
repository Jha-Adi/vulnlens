"""VulnLens command line.

Examples:
    python cli.py samples/vuln_cmd.py --provider mock
    python cli.py samples/ --provider ollama --k 3 --json out/report.json --sarif out/report.sarif
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from config import PROVIDERS, Settings
from vulnlens.llm_client import LLMUnavailableError, get_llm
from vulnlens.pipeline import AnalysisResult, analyze_file
from vulnlens.report import write_json, write_sarif
from vulnlens.static_analysis import StaticToolError

try:  # make sure the Windows console can print the report
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
except AttributeError:  # pragma: no cover
    pass


def collect_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files.extend(sorted(f for f in p.rglob("*.py") if ".venv" not in f.parts))
        elif p.suffix == ".py" and p.exists():
            files.append(p)
        else:
            print(f"warning: skipping {p} (not a .py file or directory)", file=sys.stderr)
    return files


def print_result(result: AnalysisResult, tau: float) -> None:
    s = result.summary()
    print(f"\n=== {result.file}")
    print(f"Static alerts: {s['static_alerts']} | VulnLens confirmed (c >= {tau}): {s['confirmed']} | "
          f"low confidence: {s['low_confidence']} | judged safe: {s['judged_safe']} | "
          f"fixes verified: {s['fixes_verified']}/{s['fixes_attempted']} | time {result.timings.get('total', 0):.2f}s")
    if not result.findings:
        print("No candidates from the static tools.")
        return
    header = f"{'ID':<4}{'Line':>5}  {'CWE':<8}{'Rule':<12}{'Verdict':<16}{'Conf':>6}  {'Severity':<9}{'Votes':<7}Fix"
    print(header)
    print("-" * len(header))
    for f in result.findings:
        votes = f"{f.reasoning.votes.get('VULNERABLE', 0)}/{sum(f.reasoning.votes.values())}"
        fix = "-" if not f.fix else ("verified" if f.fix.verified else "NOT verified")
        print(f"{f.id:<4}{f.candidate.line:>5}  {'CWE-' + str(f.reported_cwe):<8}{f.candidate.rule_id:<12}"
              f"{f.verdict:<16}{f.confidence:>6.2f}  {f.severity.level:<9}{votes:<7}{fix}")
    for f in result.findings:
        rep = f.reasoning.representative
        print(f"\n[{f.id}] line {f.candidate.line}: {f.candidate.code_snippet}")
        print(f"  status    : {f.status} (confidence {f.confidence:.2f}, severity {f.severity.level})")
        print(f"  evidence  : source {rep.source_line} -> sink {rep.sink_line}; sanitiser {rep.sanitizer_line}; "
              f"tainted '{rep.tainted_variable}'")
        print(f"  signals   : E={f.signals.E:.2f} A={f.signals.A:.0f} S={f.signals.S:.2f} P={f.signals.P:.1f}")
        print(f"  why       : {rep.explanation}")
        if f.fix:
            print(f"  fix       : {'VERIFIED' if f.fix.verified else 'NOT verified'} - {f.fix.message}")
            if f.fix.diff:
                print("  " + "\n  ".join(f.fix.diff.rstrip().splitlines()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VulnLens: context-aware hybrid vulnerability detection for Python")
    parser.add_argument("paths", nargs="+", help=".py files or directories to analyse")
    parser.add_argument("--provider", choices=PROVIDERS, help="LLM back end (default: LLM_PROVIDER or ollama)")
    parser.add_argument("--model", help="model name (default depends on the provider)")
    parser.add_argument("--k", type=int, help="LLM runs per candidate (majority vote)")
    parser.add_argument("--tau", type=float, help="confidence threshold for confirmed findings and fixes")
    parser.add_argument("--no-fix", action="store_true", help="do not generate fixes")
    parser.add_argument("--no-import-alerts", action="store_true", help="drop Bandit's import-only alerts (B403/B404)")
    parser.add_argument("--semgrep", action="store_true", help="also run Semgrep if it is installed")
    parser.add_argument("--json", dest="json_out", help="write a JSON report to this path")
    parser.add_argument("--sarif", dest="sarif_out", help="write a SARIF 2.1.0 report to this path")
    parser.add_argument("-v", "--verbose", action="store_true", help="log progress and timings")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env(
        provider=args.provider, model=args.model, k=args.k, tau=args.tau,
        generate_fixes=False if args.no_fix else None,
        include_import_alerts=False if args.no_import_alerts else None,
        use_semgrep=True if args.semgrep else None,
    )
    files = collect_files(args.paths)
    if not files:
        print("No Python files to analyse.", file=sys.stderr)
        return 2
    print(f"VulnLens | provider={settings.provider} model={settings.model_name} k={settings.k} "
          f"tau={settings.tau} fixes={'on' if settings.generate_fixes else 'off'}", flush=True)

    llm = get_llm(settings)
    results: list[AnalysisResult] = []
    try:
        for f in files:
            result = analyze_file(f, settings, llm)
            results.append(result)
            print_result(result, settings.tau)
    except LLMUnavailableError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 3
    except StaticToolError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 4

    if args.json_out:
        print(f"\nJSON report : {write_json(results, args.json_out)}")
    if args.sarif_out:
        print(f"SARIF report: {write_sarif(results, args.sarif_out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
