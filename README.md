# VulnLens

**Context-aware hybrid vulnerability detection for Python.** A static analyser finds candidate bugs,
an LLM *judges and explains* each one, and VulnLens **checks the LLM's evidence** before trusting it.
It also computes a calibrated confidence and a severity, and re-scans every suggested fix.

<p align="left">
  <a href="https://github.com/Jha-Adi/vulnlens/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Jha-Adi/vulnlens/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-blue">
  <img alt="tests 57" src="https://img.shields.io/badge/tests-57%20passing-brightgreen">
  <img alt="Bandit" src="https://img.shields.io/badge/static%20analysis-Bandit-yellow">
  <img alt="SARIF 2.1.0" src="https://img.shields.io/badge/export-SARIF%202.1.0-informational">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-lightgrey"></a>
</p>

![VulnLens dashboard analysing mixed_app.py: 7 static alerts reduced to 4 confirmed findings and 3 judged safe](docs/images/analyse.png)

> **Runs fully offline.** A built-in `mock` LLM lets you try the whole pipeline (UI, CLI, evaluation, tests)
> with no model, no API key and no internet. Switch to a local Ollama model, Gemini or Groq when you want real results.

---

## Why VulnLens?

LLMs are poor at *finding* vulnerabilities on their own, but good at *judging* a specific code path when
someone points at it. They are also known to make up evidence. VulnLens is built around those two facts:

| Problem | What VulnLens does |
|---|---|
| Static analysers raise many false positives | An LLM judges every alert and explains its verdict, citing source, sink and sanitiser lines |
| LLMs hallucinate line numbers and variables | **Every cited line and variable is checked** against the real file before the verdict is trusted |
| A single LLM answer is unreliable | `k` runs with a majority vote; disagreement lowers the confidence |
| A "confidence" score is usually the model's own guess | Confidence is computed from evidence validity, tool/LLM agreement, self-consistency and the tool's prior |
| Suggested fixes are rarely checked | Fixes must parse (`ast.parse`) **and** pass a Bandit re-scan, or they are marked ❌ |
| Filtering hides real bugs | **No finding is ever dropped:** weak evidence means low confidence, never silence |

**Scope:** Python, four weakness classes:

| CWE | Weakness | Typical sink |
|---|---|---|
| [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | OS command injection | `subprocess.*(shell=True)`, `os.system` |
| [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | SQL injection | f-string / `%` SQL in `cursor.execute` |
| [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | Path traversal | `open()` / `send_file()` with a request path |
| [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | Unsafe deserialisation | `pickle.loads`, `yaml.load`, `marshal` |

## Quick start

Requires **Python 3.10+** (developed and tested on 3.12, Windows 11; CI runs on Linux and Windows).

```bash
git clone https://github.com/Jha-Adi/vulnlens.git
cd vulnlens
python -m venv .venv
# Windows: .venv\Scripts\activate      macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# 1. Command line, offline
python cli.py samples/mixed_app.py --provider mock

# 2. Dashboard: pick "mock" as the LLM provider in the sidebar
streamlit run app.py
```

On Windows you can also double-click **`start_demo.bat`** (after creating the `.venv` above). It starts the
dashboard with the mock provider at <http://localhost:8501>.

Example CLI output (summary table; per-finding details and fix diffs follow it):

```text
VulnLens | provider=mock model=mock-heuristic-v1 k=3 tau=0.6 fixes=on

=== samples/mixed_app.py
Static alerts: 7 | VulnLens confirmed (c >= 0.6): 4 | low confidence: 0 | judged safe: 3 | fixes verified: 4/4 | time 2.38s
ID   Line  CWE     Rule        Verdict           Conf  Severity Votes  Fix
--------------------------------------------------------------------------
F1     18  CWE-78  B602        VULNERABLE        0.88  Critical 3/3    verified
F2     65  CWE-502 B301        VULNERABLE        0.88  Critical 3/3    verified
F3     33  CWE-89  B608        VULNERABLE        0.84  Critical 3/3    verified
F4     50  CWE-22  VL-PT-OPEN  VULNERABLE        0.79  High     2/3    verified
F5      3  CWE-502 B403        NOT_VULNERABLE    0.82  Info     0/3    -
F6      5  CWE-78  B404        NOT_VULNERABLE    0.82  Info     0/3    -
F7     25  CWE-78  B602        NOT_VULNERABLE    0.82  Info     0/3    -
```

## How it works

```mermaid
flowchart LR
    F["Python file"] --> M2["M2 Static analysis<br/>Bandit + custom CWE-22 rule<br/>(+ optional Semgrep)"]
    M2 -->|candidates| M3["M3 Context builder<br/>ast function slice,<br/>SOURCE / SINK marks"]
    M3 --> M4["M4 Knowledge<br/>CWE text +<br/>vulnerable/fixed example"]
    M4 --> M5["M5 LLM reasoning<br/>strict JSON,<br/>k runs, majority vote"]
    M5 --> M6["M6 Validation<br/>E, A, S, P<br/>→ confidence c"]
    M6 --> M7["M7 Severity<br/>rule-based"]
    M7 --> D{"VULNERABLE<br/>and c ≥ τ ?"}
    D -->|yes| M8["M8 Remediation<br/>LLM patch → ast.parse<br/>→ Bandit re-scan → diff"]
    D -->|no| M9
    M8 --> M9["M9 Report<br/>Streamlit · JSON · SARIF 2.1.0"]
```

[`vulnlens/pipeline.py`](vulnlens/pipeline.py) implements the design's **Algorithm 1** line by line:

```text
C <- merge(static_tools(F))
for each x in C:
    ctx <- slice(source(x)..sink(x)); kb <- cwe_text(x) + example
    Y <- [LLM(prompt(ctx, kb, x)) for i in 1..k]; y <- majority(Y)
    c <- calibrate(valid_lines(y), agree(y, x), consistency(Y), P)
    sev <- severity_rules(y.cwe, reachability(ctx), c)
    if y is VULNERABLE and c >= tau: fix <- LLM(fix_prompt); recheck(fix)
    report(x, y, c, sev, fix)
```

### The confidence score

For the majority answer `y` of the `k` runs, VulnLens computes four signals in `[0, 1]`:

| Signal | Meaning |
|---|---|
| **E**: evidence validity | Fraction of evidence checks that pass: the cited source line exists; the cited sink is within 1 line of the static alert; the tainted variable appears on the cited lines; the cited sanitiser line exists. A VULNERABLE answer that cites no source or variable fails those checks. |
| **A**: agreement | 1 if the LLM's CWE equals the static tool's CWE, else 0 |
| **S**: self-consistency | Share of the `k` runs that agree with the majority verdict |
| **P**: tool prior | Bandit's own confidence: LOW / MEDIUM / HIGH → 0.3 / 0.6 / 0.9 |

```text
c = sigmoid(2.0·E + 1.0·A + 1.5·S + 0.5·P − 3.0)
```

`c` is the confidence **in the reported verdict**. For NOT_VULNERABLE it is the confidence that the code is
safe, so the tool prior is used as `1 − P`. A finding is **confirmed** when it is VULNERABLE and `c ≥ τ` (default 0.6).
The weights are hand-set in [`config.py`](config.py) and can be overridden in `.env`. The bias of −3.0 means
an answer whose evidence mostly fails (E ≤ 1/3) stays below τ unless all `k` runs agree, while fully
evidenced findings score about 0.8 or more.

![Finding details: LLM explanation, source and sink lines, E/A/S/P validation table, all k runs and the re-scanned fix diff](docs/images/finding-detail.png)

### Modules: implemented vs simplified

| No. | Module | File | Status in this prototype |
|---|---|---|---|
| M1 | Ingestion | `context_builder.py` | **Simplified:** Python's built-in `ast` instead of tree-sitter; Python only |
| M2 | Static analysis | `static_analysis.py` | **Implemented:** Bandit JSON, CWE field + fallback test-ID mapping (B506 reports CWE-20, so it is mapped to 502), custom CWE-22 rule, optional Semgrep, de-duplication by (line, CWE) |
| M3 | Context builder | `context_builder.py` | **Implemented:** smallest enclosing function, ±15-line fallback, original line numbers, SINK/SOURCE marks, call sites, 6000-char budget. One caller level, not a full call graph |
| M4 | Knowledge | `knowledge.py` | **Simplified:** local catalogue of 4 CWEs with one hand-written vulnerable/fixed pair each |
| M5 | LLM reasoning | `llm_client.py`, `reasoning.py`, `mock_llm.py` | **Implemented:** Ollama / Gemini / Groq / mock; strict JSON, fence stripping, repair, one retry, safe default; `k` runs at temperature 0.7, majority vote |
| M6 | Validation | `validation.py` | **Implemented, weights hand-set:** E/A/S/P + sigmoid |
| M7 | Severity | `severity.py` | **Implemented:** CWE base level, +1 external input with no sanitiser, −1 sanitiser or c < 0.5 |
| M8 | Remediation | `remediation.py` | **Implemented:** LLM patch, import handling, `ast.parse`, Bandit re-scan, unified diff. No test execution |
| M9 | Report | `report.py`, `app.py`, `cli.py` | **Implemented:** ranking, JSON, SARIF 2.1.0, Streamlit dashboard |

## Results

Evaluated on the 12 bundled, hand-labelled sample files (13 real vulnerabilities). All three configurations
score **the same single run**; only the decision rule differs:

1. **Static-only**: every static alert counts as a finding
2. **LLM-only verdict**: the LLM's majority verdict, no validation
3. **Full VulnLens**: VULNERABLE **and** `c ≥ τ`

**Mock provider, k = 3, τ = 0.6**

| Configuration | Precision | Recall | F1 | CWE acc. | Evidence-valid | Fix-verified | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|---|
| Static-only | 0.48 | 0.92 | 0.63 | 1.00 | n/a | n/a | 12 | 13 | 1 |
| LLM-only verdict | 1.00 | 0.92 | 0.96 | 1.00 | 1.00 | n/a | 12 | 0 | 1 |
| **Full VulnLens** | **1.00** | **0.92** | **0.96** | 1.00 | 1.00 | 1.00 (12/12) | 12 | 0 | 1 |

**Simulated unreliable model (`--model mock-noisy`)**

| Configuration | Precision | Recall | F1 | Evidence-valid | TP | FP | FN |
|---|---|---|---|---|---|---|---|
| Static-only | 0.48 | 0.92 | 0.63 | n/a | 12 | 13 | 1 |
| LLM-only verdict | 0.75 | 0.46 | 0.57 | 0.75 | 6 | 2 | 7 |
| **Full VulnLens** | **1.00** | 0.46 | 0.63 | 1.00 | 6 | 0 | 7 |

How to read these:

* Static-only raises 25 alerts for 13 real bugs. Its 13 false positives are import-only alerts and the tricky look-alikes.
* The one false negative everywhere is `mixed_app.py` line 58: VulnLens cannot see a bug that no static rule flags.
* With the noisy model, evidence validation removes the two false positives whose evidence was made up. It
  **cannot** recover real bugs the model wrongly called safe, because those answers cite lines that exist.
  E checks that evidence is *real*, not that the reasoning is *right*.
* ⚠️ **Mock results show that the pipeline works; they are not a measure of LLM quality.** Run
  `python evaluate.py --provider ollama` for real-model numbers. Full tables: [`results/metrics.md`](results/metrics.md).

![Evaluation tab: metrics table and precision/recall/F1 chart for the three configurations](docs/images/evaluation.png)

## LLM providers

Choose a back end with `LLM_PROVIDER` in `.env`, `--provider` on the command line, or the dashboard sidebar.

| Provider | What you need |
|---|---|
| `mock` | Nothing. A deterministic offline stand-in that reads the same prompt a real model gets, runs simple taint heuristics and answers in the same JSON format. `mock-noisy` simulates a less reliable model. |
| `ollama` (default) | Install [Ollama](https://ollama.com), then `ollama pull qwen2.5-coder:7b` (≈ 4.7 GB). Served on `http://localhost:11434`. |
| `gemini` | `GEMINI_API_KEY=...` in `.env` (default model `gemini-2.5-flash`) |
| `groq` | `GROQ_API_KEY=...` in `.env` (default model `llama-3.3-70b-versatile`) |

```bash
cp .env.example .env        # Windows: copy .env.example .env
```

All hosted APIs are called with plain `requests`, so no vendor SDK is needed. A stopped Ollama server, missing
API keys, timeouts (one retry), rate limits, a missing Bandit and malformed JSON all produce a clear message
instead of a crash.

<details>
<summary><b>All configuration options</b> (<code>.env</code> or environment variables)</summary>

| Variable | Default | Meaning |
|---|---|---|
| `LLM_PROVIDER` | `ollama` | `ollama`, `gemini`, `groq` or `mock` |
| `LLM_MODEL` | provider default | Force one model name for whichever provider is selected |
| `OLLAMA_URL` / `OLLAMA_MODEL` | `http://localhost:11434` / `qwen2.5-coder:7b` | Local Ollama server and model |
| `GEMINI_API_KEY` / `GEMINI_MODEL` | none / `gemini-2.5-flash` | Google Gemini |
| `GROQ_API_KEY` / `GROQ_MODEL` | none / `llama-3.3-70b-versatile` | Groq |
| `VULNLENS_K` | `3` | LLM runs per candidate (majority vote) |
| `VULNLENS_TEMPERATURE` | `0.7` | Sampling temperature, used only when k > 1 |
| `VULNLENS_TAU` | `0.6` | Confidence threshold for confirmed findings and fix generation |
| `VULNLENS_GENERATE_FIXES` | `true` | Ask the LLM for a patch and re-scan it |
| `VULNLENS_INCLUDE_IMPORT_ALERTS` | `true` | Keep Bandit's `import pickle` / `import subprocess` alerts |
| `VULNLENS_CONTEXT_BUDGET` | `6000` | Max characters of code context in the prompt |
| `LLM_TIMEOUT` | `180` | Seconds per LLM request |
| `VULNLENS_W_E`, `_W_A`, `_W_S`, `_W_P`, `VULNLENS_BIAS` | `2.0`, `1.0`, `1.5`, `0.5`, `-3.0` | Confidence-formula weights |
| `VULNLENS_USE_SEMGREP` / `SEMGREP_CONFIG` | `false` / `p/python` | Optional second static analyser |

</details>

Optional: `pip install semgrep` and set `VULNLENS_USE_SEMGREP=true` (or pass `--semgrep`) to add Semgrep as a
second analyser. If it is missing or fails, it is skipped. It often fails to install natively on Windows, so it is off by default.

## Usage

```bash
# Command line: one file, several files or a folder
python cli.py samples/vuln_sql.py --provider mock
python cli.py samples --provider ollama --k 3 --json out/report.json --sarif out/report.sarif
python cli.py samples/mixed_app.py --provider mock --no-fix --no-import-alerts -v

# Streamlit dashboard
streamlit run app.py

# Evaluation (writes results/metrics.csv and results/metrics.md)
python evaluate.py --provider mock
python evaluate.py --provider mock --model mock-noisy --out results/mock_noisy
python evaluate.py --provider ollama --k 3        # real model: several minutes on a laptop

# Tests: 57 tests, all offline, about a minute (includes a headless run of the Streamlit app)
python -m pytest
```

| CLI flag | Meaning |
|---|---|
| `--provider`, `--model` | LLM back end and model |
| `--k`, `--tau` | Runs per candidate, confidence threshold |
| `--no-fix` | Skip fix generation |
| `--no-import-alerts` | Drop Bandit's import-only alerts (B403/B404) |
| `--semgrep` | Also run Semgrep if installed |
| `--json PATH`, `--sarif PATH` | Write a JSON or SARIF 2.1.0 report |
| `-v` | Log progress and timings |

The SARIF output can be uploaded to GitHub code scanning or opened in any SARIF viewer.

**Speed with a local 7B model:** each static alert costs `k` LLM calls plus one call per fix. For a live demo
use `k` = 1–3, or untick "Include import-only alerts" (`--no-import-alerts`).

## Sample files

> ⚠️ The files in [`samples/`](samples/) are **intentionally vulnerable** test fixtures. Do not deploy or reuse them.

| File | What it contains | Real bugs |
|---|---|---|
| `vuln_cmd.py` / `safe_cmd.py` | ping/nslookup endpoints: shell string vs argument list + regex check | 2 / 0 |
| `vuln_sql.py` / `safe_sql.py` | f-string and `%` SQL vs parameterised queries | 2 / 0 |
| `vuln_path.py` / `safe_path.py` | `open()` with a request path vs `realpath` + prefix check | 2 / 0 |
| `vuln_deser.py` / `safe_deser.py` | `pickle.loads` on a cookie and `yaml.load(Loader=yaml.Loader)` vs `json` / `safe_load` | 2 / 0 |
| `fp_constant_shell.py` | **Tricky false positive:** `shell=True` / `os.system` with hard-coded constants | 0 |
| `fp_signed_pickle.py` | **Tricky false positive:** `pickle.loads` only after `hmac.compare_digest` verifies the service's own signature | 0 |
| `fp_whitelist_sql.py` | **Tricky false positive:** f-string SQL whose column comes from a constant whitelist dict | 0 |
| `mixed_app.py` | Admin panel mixing 4 flagged real bugs, safe look-alikes, and one real bug **no static rule flags** (line 58) | 5 |

The sample code contains no "BUG" comments, so a real LLM cannot read the answer from the code. Ground truth
lives only in [`samples/labels.json`](samples/labels.json).

## Project layout

```text
vulnlens/
├── vulnlens/                 # the package (modules M2–M9)
│   ├── static_analysis.py    # M2  Bandit, custom CWE-22 rule, optional Semgrep, merge
│   ├── context_builder.py    # M1/M3  ast slice, SOURCE/SINK marks, call sites
│   ├── knowledge.py          # M4  CWE catalogue + examples
│   ├── llm_client.py         # M5  Ollama / Gemini / Groq / mock clients
│   ├── mock_llm.py           # M5  offline heuristic "LLM"
│   ├── reasoning.py          # M5  prompting, JSON parsing/repair, majority vote
│   ├── validation.py         # M6  evidence checks + calibrated confidence
│   ├── severity.py           # M7  rule-based severity
│   ├── remediation.py        # M8  LLM fix + ast.parse + Bandit re-scan
│   ├── pipeline.py           # Algorithm 1
│   └── report.py             # M9  JSON + SARIF 2.1.0
├── app.py                    # Streamlit dashboard
├── cli.py                    # command line
├── evaluate.py               # Static-only vs LLM-only vs full VulnLens
├── config.py                 # settings (.env / environment)
├── samples/                  # 12 labelled sample files + labels.json
├── results/                  # metrics written by evaluate.py
├── tests/                    # 57 offline pytest tests
├── docs/                     # demo script, screenshots
└── start_demo.bat            # Windows one-click offline demo
```

## Limitations

* Single-file, intra-procedural context (one level of call sites); no cross-file data flow.
* VulnLens never sees a bug that no static rule flags (recall is capped by M2), as `mixed_app.py:58` shows.
* The custom CWE-22 rule is a regex, and it treats `realpath` + `startswith`, `secure_filename` or `basename`
  in the same function as a guard.
* E checks that cited lines and variables exist and match, not that the reasoning is correct.
* Confidence weights are hand-set, not learned. Severity is rule-based.
* Fixes are checked by re-scan and `ast.parse`, not by running tests. The mock's fixes are templates.
* 12 small samples: results show trends, not final answers. Mock-provider numbers are not LLM results.

## Roadmap

- [ ] Learn w_E, w_A, w_S, w_P, b with logistic regression on a held-out validation set and report calibration (ECE)
- [ ] C support (tree-sitter, Cppcheck, Flawfinder) for CWE-120/121/122/134/190/476
- [ ] Larger datasets (Juliet with hints removed, SVEN pairs, SecurityEval) with MCC and pair accuracy
- [ ] Cross-function and cross-file slicing (call graph); similarity-based example retrieval for M4
- [ ] Re-judge patched code with the LLM and run unit tests on fixes; Semgrep taint rules by default on Linux

## Background

VulnLens is the working prototype of the system proposed in the seminar report
*"VulnLens: A Context-Aware Hybrid LLM-Based Software Vulnerability Detection System"* (Chapter 4). The report's
literature review found that LLMs work best as judges of static-analysis results rather than as stand-alone
detectors, and that explanations, confidence scores and fixes are rarely verified. VulnLens is built to address both.

A step-by-step **5-minute demo script** is in [`docs/DEMO.md`](docs/DEMO.md).

## License

[MIT](LICENSE)
