"""VulnLens Streamlit UI.

Run:  streamlit run app.py
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import tempfile
from pathlib import Path
from typing import Optional

import pandas as pd
import streamlit as st

from config import DEFAULT_MODELS, PROVIDERS, Settings
from evaluate import RESULTS_DIR, SAMPLES_DIR, EvaluationResult, run_evaluation, save
from vulnlens.knowledge import cwe_name
from vulnlens.llm_client import LLMUnavailableError, get_llm
from vulnlens.pipeline import AnalysisResult, Finding, analyze_file
from vulnlens.report import to_json_dict, to_sarif
from vulnlens.static_analysis import StaticToolError

st.set_page_config(page_title="VulnLens", page_icon="🔍", layout="wide")

SEV_COLORS = {"Critical": "#991b1b", "High": "#dc2626", "Medium": "#d97706", "Low": "#2563eb", "Info": "#6b7280"}
STATUS_STYLE = {  # status -> (line background, accent colour, short label)
    "Confirmed vulnerable": ("rgba(220,38,38,0.16)", "#dc2626", "confirmed"),
    "Possible (low confidence)": ("rgba(217,119,6,0.18)", "#d97706", "low confidence"),
    "Judged safe": ("rgba(22,163,74,0.13)", "#16a34a", "judged safe"),
    "Probably safe (low confidence)": ("rgba(107,114,128,0.16)", "#6b7280", "probably safe"),
}

CSS = """
<style>
.vl-code {font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px;
  border: 1px solid rgba(128,128,128,.3); border-radius: 8px; overflow: auto; max-height: 560px;
  background: rgba(128,128,128,.06); padding: 6px 0;}
.vl-line {display: flex; white-space: pre; line-height: 1.5; padding-right: 10px; border-left: 3px solid transparent;}
.vl-no {width: 3.2em; text-align: right; padding-right: 12px; opacity: .5; user-select: none; flex: none;}
.vl-src {flex: 1;}
.vl-tag {margin-left: 14px; font-family: system-ui, sans-serif; font-size: 11px; font-weight: 600;
  padding: 0 7px; border-radius: 9px; color: #fff; align-self: center; flex: none;}
.vl-table {width: 100%; border-collapse: collapse; font-size: 14px;}
.vl-table th {text-align: left; padding: 6px 8px; border-bottom: 2px solid rgba(128,128,128,.35); font-weight: 600;}
.vl-table td {padding: 6px 8px; border-bottom: 1px solid rgba(128,128,128,.2); vertical-align: middle;}
.vl-badge {display: inline-block; padding: 1px 10px; border-radius: 10px; color: #fff; font-size: 12px; font-weight: 600;}
.vl-bar {display: inline-block; width: 90px; height: 9px; border-radius: 5px; background: rgba(128,128,128,.25);
  vertical-align: middle; margin-right: 6px; overflow: hidden;}
.vl-bar > div {height: 100%; border-radius: 5px;}
</style>
"""

PIPELINE_DOT = """
digraph {
  rankdir=LR; bgcolor="transparent";
  node [shape=box, style="rounded,filled", fillcolor="#e0e7ff", color="#6366f1", fontname="Helvetica", fontsize=11];
  edge [color="#6366f1"];
  S [label="Static\\nBandit + CWE-22 rule"]; C [label="Context\\nast function slice"];
  K [label="Knowledge\\nCWE text + example"]; L [label="LLM\\nk runs, majority vote"];
  V [label="Validation\\nE, A, S, P -> confidence"]; Sev [label="Severity\\nrules"];
  F [label="Fix\\nLLM patch + re-scan"]; R [label="Report\\nJSON / SARIF"];
  S -> C -> K -> L -> V -> Sev -> F -> R;
  F -> S [style=dashed, label="re-check", fontsize=9, fontcolor="#6366f1"];
}
"""


# =========================================================================== sidebar
@st.cache_data(ttl=15, show_spinner=False)
def check_backend(provider: str, model: str, url: str, has_gemini: bool, has_groq: bool) -> tuple[bool, str]:
    settings = Settings(provider=provider, model=model, ollama_url=url,
                        gemini_api_key="x" if has_gemini else "", groq_api_key="x" if has_groq else "")
    try:
        return get_llm(settings).check_available()
    except LLMUnavailableError as exc:
        return False, str(exc)


def sidebar() -> Settings:
    env = Settings.from_env()
    sb = st.sidebar
    sb.header("⚙️ Settings")
    provider = sb.selectbox("LLM provider", PROVIDERS, key="provider",
                            index=PROVIDERS.index(env.provider) if env.provider in PROVIDERS else 0,
                            help="ollama = local model, gemini/groq = hosted APIs, mock = offline heuristics")
    default_model = env.model_name if provider == env.provider else DEFAULT_MODELS[provider]
    model = sb.text_input("Model name", value=default_model, key=f"model_{provider}",
                          help="For mock: 'mock-heuristic-v1', or 'mock-noisy' to simulate an unreliable model")
    overrides: dict = {}
    if provider in ("gemini", "groq"):
        key = sb.text_input(f"{provider.title()} API key (optional, overrides .env)", type="password",
                            key=f"key_{provider}")
        if key:
            overrides[f"{provider}_api_key"] = key.strip()
    k = sb.slider("k: LLM runs per candidate", 1, 5, max(1, min(5, env.k)), key="k")
    tau = sb.slider("τ: confidence threshold", 0.0, 1.0, float(env.tau), 0.05, key="tau")
    fixes = sb.toggle("Generate fixes (+ re-scan)", value=env.generate_fixes, key="fixes")
    imports = sb.checkbox("Include import-only alerts (B403/B404)", value=env.include_import_alerts,
                          key="imports", help="Turn off to save LLM calls with a slow local model")
    settings = env.with_overrides(provider=provider, model=model.strip() or DEFAULT_MODELS[provider], k=k,
                                  tau=tau, generate_fixes=fixes, include_import_alerts=imports, **overrides)
    ok, msg = check_backend(provider, settings.model_name, settings.ollama_url,
                            bool(settings.gemini_api_key), bool(settings.groq_api_key))
    (sb.success if ok else sb.warning)(msg)
    if not ok and provider != "mock":
        sb.caption("Tip: choose **mock** to run the whole pipeline offline.")
    w = settings.weights
    sb.caption(f"Confidence c = σ({w.w_E}·E + {w.w_A}·A + {w.w_S}·S + {w.w_P}·P {w.b:+})  ·  "
               f"temperature {settings.run_temperature} for k = {k}")
    return settings


# =========================================================================== rendering helpers
def code_view(source: str, findings: list[Finding]) -> str:
    by_line: dict[int, Finding] = {}
    for f in findings:  # keep the most serious finding per line
        cur = by_line.get(f.candidate.line)
        if cur is None or (f.is_vulnerable and not cur.is_vulnerable):
            by_line[f.candidate.line] = f
    rows = []
    for n, text in enumerate(source.splitlines(), start=1):
        f = by_line.get(n)
        if f:
            bg, accent, label = STATUS_STYLE[f.status]
            tag = f'<span class="vl-tag" style="background:{accent}">{f.id} · CWE-{f.reported_cwe} · {label}</span>'
            style = f' style="background:{bg};border-left-color:{accent}"'
        else:
            tag, style = "", ""
        rows.append(f'<div class="vl-line"{style}><span class="vl-no">{n}</span>'
                    f'<span class="vl-src">{html.escape(text) or "&nbsp;"}</span>{tag}</div>')
    return CSS + f'<div class="vl-code">{"".join(rows)}</div>'


def results_table(findings: list[Finding]) -> str:
    head = ("<tr><th>ID</th><th>Line</th><th>CWE</th><th>Static rule</th><th>LLM verdict (votes)</th>"
            "<th>Confidence</th><th>Severity</th><th>Status</th><th>Fix</th></tr>")
    body = []
    for f in findings:
        _, accent, _ = STATUS_STYLE[f.status]
        votes = f"{f.reasoning.votes.get('VULNERABLE', 0)}/{sum(f.reasoning.votes.values())} vuln"
        fix = "—" if not f.fix else ("✅ verified" if f.fix.verified else "❌ not verified")
        verdict = "🔴 VULNERABLE" if f.is_vulnerable else "🟢 NOT_VULNERABLE"
        body.append(
            f"<tr><td><b>{f.id}</b></td><td>{f.candidate.line}</td>"
            f"<td>CWE-{f.reported_cwe}<br><small>{html.escape(cwe_name(f.reported_cwe))}</small></td>"
            f"<td><code>{html.escape(f.candidate.rule_id)}</code></td>"
            f"<td>{verdict}<br><small>{votes}</small></td>"
            f'<td><span class="vl-bar"><div style="width:{f.confidence * 100:.0f}%;background:{accent}"></div>'
            f"</span>{f.confidence:.2f}</td>"
            f'<td><span class="vl-badge" style="background:{SEV_COLORS[f.severity.level]}">{f.severity.level}</span></td>'
            f'<td style="color:{accent};font-weight:600">{f.status}</td><td>{fix}</td></tr>')
    return CSS + f'<table class="vl-table">{head}{"".join(body)}</table>'


def _line(source_lines: list[str], n: Optional[int]) -> str:
    if n is None:
        return "—"
    if 1 <= n <= len(source_lines):
        return f"line {n}: `{source_lines[n - 1].strip()}`"
    return f"line {n} (⚠️ not in the file)"


def finding_details(f: Finding, source: str, tau: float) -> None:
    rep = f.reasoning.representative
    lines = source.splitlines()
    title = (f"{f.id} · line {f.candidate.line} · CWE-{f.reported_cwe} {cwe_name(f.reported_cwe)} · "
             f"{f.status} · confidence {f.confidence:.2f}")
    with st.expander(title, expanded=f.id == "F1"):
        left, right = st.columns([3, 2])
        with left:
            st.markdown(f"**Static alert:** `{f.candidate.rule_id}` ({f.candidate.tool}) — {f.candidate.message}")
            st.markdown(f"**LLM explanation:** {rep.explanation}")
            st.markdown(f"**Source →** {_line(lines, rep.source_line)}  \n"
                        f"**Sink →** {_line(lines, rep.sink_line)}  \n"
                        f"**Sanitiser:** {_line(lines, rep.sanitizer_line)}  \n"
                        f"**Tainted variable:** `{rep.tainted_variable or '—'}`")
            st.markdown("**Severity:** " + f.severity.level + " — " + "; ".join(f.severity.reasons))
        with right:
            s = f.signals
            st.markdown("**Validation signals**")
            st.dataframe(pd.DataFrame([
                {"Signal": "E evidence validity", "Value": round(s.E, 2)},
                {"Signal": "A CWE agreement (tool vs LLM)", "Value": round(s.A, 2)},
                {"Signal": "S self-consistency (k runs)", "Value": round(s.S, 2)},
                {"Signal": "P tool confidence" + (" (used as 1-P)" if not f.is_vulnerable else ""),
                 "Value": round(s.P, 2)},
                {"Signal": f"c = calibrated confidence (τ = {tau})", "Value": round(f.confidence, 3)},
            ]), hide_index=True)
            icons = {True: "✅", False: "❌", None: "➖"}
            st.markdown("  \n".join(f"{icons[c.passed]} {c.name} — {html.escape(c.detail)}" for c in s.checks))

        st.markdown(f"**All {len(f.reasoning.runs)} LLM runs** (majority: {f.verdict})")
        st.dataframe(pd.DataFrame([{
            "run": i + 1, "verdict": r.verdict, "cwe": r.cwe, "source": r.source_line, "sink": r.sink_line,
            "sanitiser": r.sanitizer_line, "tainted": r.tainted_variable, "self-conf": r.confidence_self,
            "parsed": "yes" + (" (after retry)" if r.retried else "") if r.parse_ok else "no",
            "explanation": r.explanation} for i, r in enumerate(f.reasoning.runs)]), hide_index=True)

        if f.fix:
            if f.fix.verified:
                st.success(f"✅ Fix verified by re-scan. {f.fix.message}")
            else:
                st.error(f"❌ Fix not verified. {f.fix.message}")
            if f.fix.diff:
                st.code(f.fix.diff, language="diff")
        elif f.is_vulnerable:
            st.info(f"No fix generated: confidence {f.confidence:.2f} is below τ = {tau}"
                    if f.confidence < tau else "Fix generation is turned off in the sidebar.")
        if st.toggle("Show the prompt sent to the LLM", key=f"prompt_{f.id}_{f.candidate.line}"):
            st.code(f.reasoning.prompt, language="markdown")


def comparison(result: AnalysisResult) -> None:
    s = result.summary()
    st.subheader("Static only vs VulnLens")
    a, b = st.columns(2)
    with a.container(border=True):
        st.markdown("**Static analysis only**")
        st.metric("Alerts to review by hand", s["static_alerts"])
        st.caption("Every Bandit / rule hit is treated as a finding, with no explanation or ranking.")
    with b.container(border=True):
        st.markdown("**VulnLens**")
        c1, c2, c3 = st.columns(3)
        c1.metric("Confirmed (c ≥ τ)", s["confirmed"])
        c2.metric("Low confidence", s["low_confidence"])
        c3.metric("Judged safe", s["judged_safe"])
        st.caption(f"Fixes verified by re-scan: {s['fixes_verified']}/{s['fixes_attempted']} · "
                   f"time {result.timings.get('total', 0):.1f}s (LLM {result.timings.get('llm', 0):.1f}s)")


# =========================================================================== tabs
def analyse_tab(settings: Settings) -> None:
    mode = st.radio("Input", ["Bundled sample", "Upload a .py file"], horizontal=True, key="mode")
    source: Optional[str] = None
    display_name = ""
    if mode == "Bundled sample":
        names = sorted(p.name for p in SAMPLES_DIR.glob("*.py"))
        choice = st.selectbox("Sample file", names, index=names.index("mixed_app.py") if "mixed_app.py" in names else 0,
                              key="sample")
        source = (SAMPLES_DIR / choice).read_text(encoding="utf-8")
        display_name = f"samples/{choice}"
    else:
        upload = st.file_uploader("Python file", type=["py"], key="upload")
        if upload is not None:
            source = upload.getvalue().decode("utf-8", errors="replace")
            display_name = Path(upload.name).name
    if source is None:
        st.info("Upload a .py file or pick a bundled sample.")
        return

    run_key = hashlib.sha256((source + json.dumps(settings.public_dict(), sort_keys=True, default=str)).encode()).hexdigest()
    if st.button("▶ Run VulnLens", type="primary", key="run"):
        progress = st.progress(0.0, text="Starting…")

        def report(stage: str, i: int, n: int) -> None:
            progress.progress(min(1.0, i / max(n, 1)), text=f"{stage} ({i}/{n})")

        try:
            with tempfile.TemporaryDirectory(prefix="vulnlens_ui_") as tmp:
                path = Path(tmp) / (Path(display_name).name or "upload.py")
                path.write_text(source, encoding="utf-8")
                result = analyze_file(path, settings, get_llm(settings), progress=report, display_name=display_name)
            st.session_state["result"] = result
            st.session_state["result_key"] = run_key
        except LLMUnavailableError as exc:
            st.error(f"LLM back end not available: {exc}")
            st.info("Tip: choose **mock** in the sidebar to run the full pipeline offline.")
        except StaticToolError as exc:
            st.error(f"Static analysis failed: {exc}")
        progress.empty()

    result: Optional[AnalysisResult] = st.session_state.get("result")
    if result is None or result.file != display_name:
        st.markdown(f"**{display_name}**")
        st.html(code_view(source, []))
        return
    if st.session_state.get("result_key") != run_key:
        st.warning("The file or settings changed since this run — click **Run VulnLens** again to refresh.")

    comparison(result)
    st.subheader("Code (flagged lines highlighted)")
    st.html(code_view(result.source, result.findings))
    if not result.findings:
        st.success("The static tools raised no candidates for the four target CWEs in this file.")
        return
    st.subheader("Findings (ranked by severity, then confidence)")
    st.html(results_table(result.findings))
    st.subheader("Details")
    for f in result.findings:
        finding_details(f, result.source, settings.tau)

    st.subheader("Export")
    stem = Path(result.file).stem
    d1, d2 = st.columns(2)
    d1.download_button("⬇ JSON report", json.dumps(to_json_dict(result), indent=2), f"vulnlens_{stem}.json",
                       "application/json", key="dl_json")
    d2.download_button("⬇ SARIF 2.1.0", json.dumps(to_sarif(result), indent=2), f"vulnlens_{stem}.sarif",
                       "application/sarif+json", key="dl_sarif")


def evaluation_tab(settings: Settings) -> None:
    results_dir = Path(os.getenv("VULNLENS_RESULTS_DIR") or RESULTS_DIR)
    st.markdown(
        "Runs the pipeline **once** on every labelled sample in `samples/` and scores three decision rules "
        "against `samples/labels.json`:\n"
        "1. **Static-only** — every static candidate is a positive\n"
        "2. **LLM-only verdict** — the LLM's majority verdict, no validation\n"
        "3. **Full VulnLens** — VULNERABLE *and* confidence ≥ τ")
    if settings.provider == "mock":
        st.caption("Using the mock provider: this checks that the pipeline works; the numbers are not LLM results. "
                   "Model `mock-noisy` simulates a less reliable model to show what validation adds.")
    else:
        st.caption("With a real model this makes roughly (number of alerts × k) LLM calls; it can take several "
                   "minutes on a laptop. Lower k or turn off fixes/import alerts to speed it up.")
    if st.button("▶ Run evaluation", type="primary", key="run_eval"):
        progress = st.progress(0.0, text="Starting…")
        try:
            ev = run_evaluation(settings, SAMPLES_DIR,
                                progress=lambda name, i, n: progress.progress(min(1.0, i / max(n, 1)),
                                                                              text=f"{name} ({i}/{n})"))
            save(ev, results_dir)
            st.session_state["evaluation"] = ev
        except LLMUnavailableError as exc:
            st.error(f"LLM back end not available: {exc}")
        except StaticToolError as exc:
            st.error(f"Static analysis failed: {exc}")
        progress.empty()

    ev: Optional[EvaluationResult] = st.session_state.get("evaluation")
    if ev is None:
        saved = results_dir / "metrics.md"
        if saved.exists():
            st.markdown("**Last saved results** (`results/metrics.md`):")
            st.markdown(saved.read_text(encoding="utf-8"))
        return
    s = ev.settings
    st.markdown(f"**Results** — provider `{s.get('provider')}`, model `{s.get('model')}`, k = {s.get('k')}, "
                f"τ = {s.get('tau')} (saved to `results/metrics.csv` and `results/metrics.md`)")
    table = pd.DataFrame(ev.table())
    st.dataframe(table, hide_index=True)
    chart = table.set_index("Configuration")[["Precision", "Recall", "F1"]].apply(pd.to_numeric, errors="coerce")
    st.bar_chart(chart.T, stack=False)
    st.markdown("**Per file**")
    st.dataframe(pd.DataFrame(ev.per_file), hide_index=True)


def about_tab() -> None:
    st.markdown("""
**VulnLens** implements the hybrid design from the seminar report *“VulnLens: A Context-Aware Hybrid LLM-Based
Software Vulnerability Detection System”* (Chapter 4) for **Python**: the static analyser finds candidates, the LLM
**judges and explains** each one (it never detects on its own), and VulnLens checks the cited evidence, computes a
calibrated confidence and a severity, and re-scans any suggested fix. No finding is hidden: weak evidence is shown
with low confidence.

| Module | Role | In this prototype |
|---|---|---|
| M1 Ingestion | parse code, find functions | Python `ast` (simplified; no tree-sitter, no C) |
| M2 Static analysis | candidates with line, rule, CWE | Bandit + custom CWE-22 rule (+ optional Semgrep) |
| M3 Context builder | source→sink slice | enclosing function, numbered lines, SOURCE/SINK marks, call sites, 6000-char budget |
| M4 Knowledge | CWE text + example | local catalogue for CWE-78/89/22/502, one vulnerable/fixed pair each |
| M5 LLM reasoning | verdict + evidence as JSON | Ollama / Gemini / Groq / mock, k runs, majority vote |
| M6 Validation | E, A, S, P → confidence | hand-set weights (learned by logistic regression in the full version) |
| M7 Severity | CWE base ± reachability/sanitiser | rules |
| M8 Remediation | patch + re-check | LLM patch, `ast.parse`, Bandit re-scan, unified diff |
| M9 Report | ranked findings, export | Streamlit UI, JSON, SARIF 2.1.0 |

**Limitations:** single-file analysis; a bug no static rule flags is never seen (see `mixed_app.py` line 58);
severity comes from simple rules; the sample set is small; mock-provider numbers are not LLM results.
""")


# =========================================================================== main
def main() -> None:
    settings = sidebar()
    st.title("VulnLens: Context-Aware Hybrid Vulnerability Detection")
    st.caption("Static analysis finds candidates · an LLM judges and explains each one · VulnLens checks the "
               "evidence, scores confidence and severity, and re-scans suggested fixes. "
               "Python · CWE-78, CWE-89, CWE-22, CWE-502")
    with st.expander("Pipeline", expanded=True):
        st.graphviz_chart(PIPELINE_DOT)
    analyse, evaluation, about = st.tabs(["🔍 Analyse a file", "📊 Evaluation", "ℹ️ About"])
    with analyse:
        analyse_tab(settings)
    with evaluation:
        evaluation_tab(settings)
    with about:
        about_tab()


main()
