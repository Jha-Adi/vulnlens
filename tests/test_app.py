"""Smoke test of the Streamlit UI with the mock provider (headless, via streamlit.testing)."""
from __future__ import annotations

from conftest import ROOT
from streamlit.testing.v1 import AppTest


def test_streamlit_app_runs_end_to_end_with_mock(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNLENS_RESULTS_DIR", str(tmp_path))  # don't overwrite results/
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=180)
    at.run()
    assert not at.exception, at.exception

    at.selectbox(key="provider").set_value("mock").run()
    at.selectbox(key="sample").set_value("vuln_sql.py").run()
    at.button(key="run").click().run()
    assert not at.exception, at.exception

    result = at.session_state["result"]
    assert result.file == "samples/vuln_sql.py" and len(result.confirmed) == 2
    assert any("Fix verified by re-scan" in s.value for s in at.success)

    at.button(key="run_eval").click().run()
    assert not at.exception, at.exception
    ev = at.session_state["evaluation"]
    assert [m.name for m in ev.metrics] == ["Static-only", "LLM-only verdict", "Full VulnLens"]
    assert (tmp_path / "metrics.csv").exists() and (tmp_path / "metrics.md").exists()
