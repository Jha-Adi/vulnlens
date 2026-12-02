"""VulnLens: a context-aware hybrid (static analysis + LLM) vulnerability detector for Python.

Modules follow the seminar report's architecture (M1-M9):

* ``static_analysis`` (M2): Bandit (+ optional Semgrep) + a custom CWE-22 rule
* ``context_builder`` (M3): ``ast``-based function slice with numbered lines
* ``knowledge`` (M4): local CWE knowledge + one vulnerable/fixed example each
* ``llm_client`` / ``reasoning`` (M5): provider abstraction, prompting, k-run majority vote
* ``validation`` (M6): evidence checks and calibrated confidence
* ``severity`` (M7): rule-based severity
* ``remediation`` (M8): LLM fix + Bandit re-scan
* ``pipeline``: Algorithm 1 tying everything together
* ``report`` (M9): JSON + SARIF 2.1.0 export
"""

__version__ = "0.1.0"
