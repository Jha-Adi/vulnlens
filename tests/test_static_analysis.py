"""M2: Bandit parsing, CWE mapping, custom CWE-22 rule and merging."""
from __future__ import annotations

import pytest

from conftest import SAMPLES
from vulnlens.static_analysis import (Candidate, custom_path_traversal_rule, map_cwe, merge_candidates,
                                      parse_bandit_json, run_static_tools)

BANDIT_REPORT = {
    "errors": [],
    "results": [
        {"filename": "app.py", "line_number": 14, "test_id": "B602",
         "test_name": "subprocess_popen_with_shell_equals_true", "issue_severity": "HIGH",
         "issue_confidence": "HIGH", "issue_cwe": {"id": 78, "link": ""},
         "issue_text": "subprocess call with shell=True identified", "code": "14 os.system(x)\n"},
        {"filename": "app.py", "line_number": 14, "test_id": "B607", "test_name": "start_process_with_partial_path",
         "issue_severity": "LOW", "issue_confidence": "HIGH", "issue_cwe": {"id": 78, "link": ""},
         "issue_text": "partial path", "code": "14 os.system(x)\n"},
        {"filename": "app.py", "line_number": 22, "test_id": "B506", "test_name": "yaml_load",
         "issue_severity": "MEDIUM", "issue_confidence": "HIGH", "issue_cwe": {"id": 20, "link": ""},
         "issue_text": "Use of unsafe yaml load", "code": "22 yaml.load(d)\n"},
        {"filename": "app.py", "line_number": 30, "test_id": "B105", "test_name": "hardcoded_password_string",
         "issue_severity": "LOW", "issue_confidence": "MEDIUM", "issue_cwe": {"id": 259, "link": ""},
         "issue_text": "Possible hardcoded password", "code": "30 pw = 'x'\n"},
    ],
}


def test_parse_bandit_json_keeps_only_target_cwes():
    cands = parse_bandit_json(BANDIT_REPORT, "app.py")
    assert [(c.line, c.rule_id, c.cwe) for c in cands] == [(14, "B602", 78), (14, "B607", 78), (22, "B506", 502)]
    first = cands[0]
    assert first.severity == "HIGH" and first.confidence == "HIGH"
    assert first.code_snippet == "os.system(x)"
    assert first.message.startswith("subprocess call")


def test_cwe_mapping_uses_bandit_field_then_fallback():
    assert map_cwe("B602", 78) == 78           # Bandit's own CWE
    assert map_cwe("B506", 20) == 502          # fallback: yaml_load reports CWE-20
    assert map_cwe("B608", None) == 89         # missing CWE field
    assert map_cwe("B403", None) == 502
    assert map_cwe("B105", 259) is None        # out of scope


def test_merge_deduplicates_by_line_and_cwe():
    merged = merge_candidates(parse_bandit_json(BANDIT_REPORT, "app.py"))
    assert [(c.line, c.cwe) for c in merged] == [(14, 78), (22, 502)]
    assert merged[0].rule_id == "B602" and merged[0].related_rules == ["B607"]


def test_merge_prefers_injection_rule_on_ties():
    a = Candidate("f", 8, "B607", "t", 78, "LOW", "HIGH", "", "")
    b = Candidate("f", 8, "B602", "t", 78, "LOW", "HIGH", "", "")
    assert merge_candidates([a, b])[0].rule_id == "B602"


def test_custom_cwe22_rule_flags_unguarded_open_only():
    vulnerable = (
        "from flask import request\n"
        "def download():\n"
        "    name = request.args.get('f')\n"
        "    with open(name) as fh:\n"
        "        return fh.read()\n"
    )
    guarded = (
        "import os\nfrom flask import request\n"
        "def download():\n"
        "    p = os.path.realpath(os.path.join(BASE, request.args.get('f')))\n"
        "    if not p.startswith(BASE):\n"
        "        raise ValueError()\n"
        "    with open(p) as fh:\n"
        "        return fh.read()\n"
    )
    hits = custom_path_traversal_rule(vulnerable, "v.py")
    assert [(c.line, c.cwe, c.rule_id) for c in hits] == [(4, 22, "VL-PT-OPEN")]
    assert custom_path_traversal_rule(guarded, "g.py") == []
    # constant path / no user input in the file -> nothing
    assert custom_path_traversal_rule("def f():\n    open('a.txt')\n", "c.py") == []


def test_run_static_tools_on_sample():
    cands = run_static_tools(SAMPLES / "vuln_cmd.py")
    assert {(c.line, c.cwe) for c in cands} == {(3, 78), (14, 78), (22, 78)}
    no_imports = run_static_tools(SAMPLES / "vuln_cmd.py", include_import_alerts=False)
    assert {c.line for c in no_imports} == {14, 22}


@pytest.mark.parametrize("name, expected", [
    ("vuln_path.py", {(15, 22), (23, 22)}),
    ("safe_path.py", set()),
    ("vuln_deser.py", {(3, 502), (15, 502), (22, 502)}),
])
def test_static_candidates_per_sample(name, expected):
    assert {(c.line, c.cwe) for c in run_static_tools(SAMPLES / name)} == expected
