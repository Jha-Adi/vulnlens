"""Full pipeline (mock provider), remediation re-check, JSON/SARIF reports, evaluation."""
from __future__ import annotations

import json

import pytest

from conftest import SAMPLES
from evaluate import compute_metrics, load_labels, run_evaluation
from vulnlens.llm_client import LLMUnavailableError, OllamaClient
from vulnlens.pipeline import analyze_file
from vulnlens.remediation import apply_patch, split_imports
from vulnlens.report import to_json_dict, to_sarif


@pytest.fixture(scope="module")
def sql_result():
    from config import Settings
    return analyze_file(SAMPLES / "vuln_sql.py", Settings(provider="mock", k=3, tau=0.6))


def test_pipeline_confirms_real_bugs_and_verifies_fixes(sql_result):
    assert sql_result.static_alerts == 2
    assert {f.candidate.line for f in sql_result.confirmed} == {19, 27}
    for f in sql_result.findings:
        assert f.is_vulnerable and f.confidence >= 0.6 and f.signals.E == 1.0
        assert len(f.reasoning.runs) == 3
        assert f.fix is not None and f.fix.parses and f.fix.verified
        assert "?" in f.fix.patched_code and "+++ b/vuln_sql.py" in f.fix.diff
    assert {"static", "llm", "total"} <= set(sql_result.timings)


def test_pipeline_rejects_tricky_false_positives(mock_settings):
    for name in ("fp_constant_shell.py", "fp_whitelist_sql.py"):
        result = analyze_file(SAMPLES / name, mock_settings)
        assert result.static_alerts >= 1
        assert result.confirmed == []
        assert all(f.verdict == "NOT_VULNERABLE" and f.severity.level == "Info" for f in result.findings)
        assert all(f.fix is None for f in result.findings)


def test_findings_ranked_by_severity_then_confidence(mock_settings):
    result = analyze_file(SAMPLES / "mixed_app.py", mock_settings)
    order = ["Critical", "High", "Medium", "Low", "Info"]
    ranks = [order.index(f.severity.level) for f in result.findings]
    assert ranks == sorted(ranks)
    assert [f.id for f in result.findings] == [f"F{i}" for i in range(1, len(result.findings) + 1)]


def test_sarif_structure(sql_result):
    sarif = to_sarif(sql_result)
    assert sarif["version"] == "2.1.0" and "sarif-2.1.0" in sarif["$schema"]
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "VulnLens"
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert rule_ids == ["CWE-89"] and len(set(rule_ids)) == len(rule_ids)
    assert len(run["results"]) == 2
    for res in run["results"]:
        assert res["ruleId"] in rule_ids and run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in {"none", "note", "warning", "error"}
        region = res["locations"][0]["physicalLocation"]["region"]
        assert isinstance(region["startLine"], int) and region["startLine"] >= 1
        assert res["message"]["text"]
    json.dumps(sarif)  # serialisable


def test_json_report(sql_result):
    data = to_json_dict(sql_result)
    json.dumps(data)
    f = data["files"][0]
    assert f["summary"]["confirmed"] == 2 and f["findings"][0]["id"] == "F1"
    assert "gemini_api_key" not in data["settings"] and "groq_api_key" not in data["settings"]


def test_apply_patch_reindents_and_adds_imports():
    source = "import os\n\nclass A:\n    @dec\n    def f(self, x):\n        os.system(x)\n"
    imports, region = split_imports(
        "```python\nimport shlex\nimport subprocess\ndef f(self, x):\n    subprocess.run(shlex.split(x))\n```"
        .split("```python\n")[1].split("```")[0])
    assert imports == ["import shlex", "import subprocess"]
    new, start, end = apply_patch(source, 4, 6, region, imports)
    lines = new.splitlines()
    assert lines[1:3] == ["import shlex", "import subprocess"]
    assert lines[start - 1] == "    @dec"                    # decorator restored
    assert lines[end - 1] == "        subprocess.run(shlex.split(x))"


def test_evaluation_with_mock(mock_settings):
    ev = run_evaluation(mock_settings, SAMPLES)
    names = [m.name for m in ev.metrics]
    assert names == ["Static-only", "LLM-only verdict", "Full VulnLens"]
    static, llm_only, full = ev.metrics
    labels = load_labels(SAMPLES / "labels.json")
    n_vuln = sum(1 for ls in labels.values() for l in ls if l["vulnerable"])
    for m in ev.metrics:
        assert m.tp + m.fn == n_vuln
    assert static.fp > full.fp            # VulnLens removes static false positives
    assert full.precision >= static.precision
    assert full.fn >= 1                   # mixed_app.py line 58 has no static alert
    assert len(ev.per_file) == len(labels)


def test_compute_metrics_scoring_rules(sql_result):
    labels = {"vuln_sql.py": [{"line": 19, "cwe": 89, "vulnerable": True},
                              {"line": 27, "cwe": 89, "vulnerable": False}]}
    metrics = compute_metrics({"vuln_sql.py": sql_result}, labels)
    static = metrics[0]
    assert (static.tp, static.fp, static.fn) == (1, 1, 0)
    assert static.precision == 0.5 and static.recall == 1.0


def test_ollama_unreachable_gives_clear_error():
    client = OllamaClient("qwen2.5-coder:7b", base_url="http://127.0.0.1:9", timeout=2)
    with pytest.raises(LLMUnavailableError, match="mock"):
        client.generate("hi")
    ok, msg = client.check_available()
    assert not ok and "not running" in msg
