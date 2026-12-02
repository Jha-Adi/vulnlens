# 5-minute demo script

A walkthrough of VulnLens for a reviewer, mentor or interviewer. Everything runs offline with the `mock`
provider; switch to `ollama` in the sidebar if a local model is running.

Start the dashboard with `streamlit run app.py` (or double-click `start_demo.bat` on Windows).

## 1. The idea (0:00–0:40)

Point at the pipeline diagram at the top of the page:

> "The static tool finds candidates, the LLM only judges them, and VulnLens checks the LLM's evidence before
> trusting it."

Sidebar: provider `mock` (or `ollama` if it is running), k = 3, τ = 0.6.

## 2. A real file with several issues (0:40–1:50)

Keep the default sample `mixed_app.py` and click **Run VulnLens**.

* Static only: **7 alerts**. VulnLens: **4 confirmed, 3 judged safe**.
* Findings table: the Critical command injection (line 18) ranks first. Open **F1**: the explanation,
  source line 17 → sink line 18, E = 1, A = 1, S = 1, confidence ≈ 0.88, and all three runs.

## 3. False positive correctly rejected (1:50–2:50)

Pick `fp_whitelist_sql.py` and run it. Bandit flags the f-string SQL (B608), but VulnLens says
**NOT_VULNERABLE** with confidence ≈ 0.85 and severity Info. It cites **sanitiser line 14**,
`SORT_COLUMNS.get(...)`, a constant whitelist. The alert is still listed, not hidden.

The same story works with `fp_constant_shell.py` (`shell=True` with constants) and `fp_signed_pickle.py`
(HMAC-checked pickle).

## 4. Fix re-check (2:50–3:40)

Pick `vuln_sql.py` and run it. Open a finding's diff: the f-string becomes a `?` placeholder with
`(username,)`, and the status reads **✅ Fix verified by re-scan: rule B608 no longer fires**.

Explain: the patch must parse with `ast.parse` and pass a Bandit re-scan, otherwise it shows ❌.

## 5. Metrics (3:40–4:40)

Open the **Evaluation** tab and click **Run evaluation**.

* Static-only precision **0.48** vs VulnLens **1.00** at the same recall (0.92).
* The single miss is `mixed_app.py` line 58, a real bug no static rule flags.

Then set the model name to **`mock-noisy`** and run again: LLM-only precision drops to **0.75**, while full
VulnLens stays at **1.00**, because the hallucinated answers fail the evidence checks.

To show one, run `fp_constant_shell.py` with `mock-noisy` and open the `import subprocess` finding: 2 of 3 runs
vote VULNERABLE but cite source line 34 in an 18-line file (⚠️ not in the file), so E = 0.33, c = 0.53, and it
is shown as *Possible (low confidence)*: listed, not hidden, and no fix is generated.

## 6. Honest limits and next steps (4:40–5:00)

* Mock numbers demonstrate the pipeline, not an LLM. Real numbers come from
  `python evaluate.py --provider ollama`.
* Next: learned confidence weights, C support and bigger datasets.
