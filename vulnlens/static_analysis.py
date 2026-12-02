"""M2 - Static analysis.

Runs Bandit (``bandit -f json``), an optional Semgrep pass, and a small custom
CWE-22 rule (Bandit is weak on path traversal). Every hit is turned into a
:class:`Candidate`; only the four target CWEs are kept, and duplicates on the
same (line, CWE) are merged.
"""
from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from config import TARGET_CWES

from .context_builder import find_enclosing_function, node_span, safe_parse

log = logging.getLogger(__name__)

RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
#: Tie-break when merging alerts of equal severity/confidence on one line: prefer the
#: rule that describes the injection itself over generic subprocess warnings.
_RULE_PRIORITY = {"B607": -2, "B603": -1, "B404": -3, "B403": -3}

#: Fallback CWE mapping from Bandit test IDs (used when Bandit's own CWE field is
#: missing or is not one of the target CWEs, e.g. B506 yaml_load reports CWE-20).
BANDIT_TEST_TO_CWE: dict[str, int] = {
    # CWE-78 OS command injection
    "B404": 78, "B602": 78, "B603": 78, "B604": 78, "B605": 78, "B606": 78, "B607": 78, "B609": 78,
    # CWE-89 SQL injection
    "B608": 89, "B610": 89, "B611": 89,
    # CWE-502 unsafe deserialisation (pickle, marshal, yaml.load, torch.load)
    "B301": 502, "B302": 502, "B403": 502, "B506": 502, "B614": 502,
    # CWE-22 path traversal
    "B202": 22,
}


class StaticToolError(RuntimeError):
    """The static analyser could not be run at all (e.g. Bandit is not installed)."""


@dataclass
class Candidate:
    """One static-analysis alert that the LLM will judge."""

    file: str
    line: int
    rule_id: str
    test_name: str
    cwe: int
    severity: str        # LOW / MEDIUM / HIGH (tool's own rating)
    confidence: str      # LOW / MEDIUM / HIGH (tool's own rating)
    code_snippet: str
    message: str
    tool: str = "bandit"
    related_rules: list[str] = field(default_factory=list)

    @property
    def is_import_alert(self) -> bool:
        """Bandit B4xx 'blacklist import' alerts point at an import, not a sink."""
        return bool(re.fullmatch(r"B4\d\d", self.rule_id))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- CWE mapping
def map_cwe(test_id: str, bandit_cwe: Optional[int]) -> Optional[int]:
    """Return the target CWE for a Bandit result, or None if it is out of scope."""
    if bandit_cwe in TARGET_CWES:
        return bandit_cwe
    return BANDIT_TEST_TO_CWE.get(test_id)


def _line_text(lines: list[str], n: int) -> str:
    return lines[n - 1].strip() if 0 < n <= len(lines) else ""


# --------------------------------------------------------------------------- Bandit
def parse_bandit_json(data: dict[str, Any], file: str, lines: Optional[list[str]] = None) -> list[Candidate]:
    """Convert Bandit's JSON report into target-CWE candidates."""
    candidates: list[Candidate] = []
    for result in data.get("results", []):
        test_id = str(result.get("test_id", ""))
        cwe_info = result.get("issue_cwe") or {}
        try:
            bandit_cwe = int(cwe_info.get("id")) if cwe_info.get("id") is not None else None
        except (TypeError, ValueError):
            bandit_cwe = None
        cwe = map_cwe(test_id, bandit_cwe)
        if cwe is None:
            continue
        line = int(result.get("line_number") or 0)
        snippet = _line_text(lines, line) if lines else _snippet_from_code(result.get("code", ""), line)
        candidates.append(Candidate(
            file=file, line=line, rule_id=test_id,
            test_name=str(result.get("test_name", "")), cwe=cwe,
            severity=str(result.get("issue_severity", "LOW")).upper(),
            confidence=str(result.get("issue_confidence", "LOW")).upper(),
            code_snippet=snippet, message=str(result.get("issue_text", "")).strip(), tool="bandit",
        ))
    return candidates


def _snippet_from_code(code: str, line: int) -> str:
    """Bandit's 'code' field is 'N text' lines; pick the flagged one."""
    for row in code.splitlines():
        number, _, text = row.partition(" ")
        if number.isdigit() and int(number) == line:
            return text.strip()
    return code.strip().splitlines()[0] if code.strip() else ""


def run_bandit(path: str | Path, timeout: int = 120) -> dict[str, Any]:
    """Run Bandit on one file and return its parsed JSON report."""
    commands = [[sys.executable, "-m", "bandit"]]
    if shutil.which("bandit"):
        commands.append(["bandit"])
    last_error = ""
    for base in commands:
        try:
            proc = subprocess.run(base + ["-f", "json", "-q", str(path)], capture_output=True,
                                  text=True, encoding="utf-8", errors="replace", timeout=timeout)
        except FileNotFoundError as exc:
            last_error = str(exc)
            continue
        except subprocess.TimeoutExpired as exc:
            raise StaticToolError(f"Bandit timed out after {timeout}s on {path}") from exc
        out = proc.stdout.strip()
        if out and "{" in out:  # exit code 1 just means "issues found"
            try:
                return json.loads(out[out.index("{"):])
            except json.JSONDecodeError as exc:
                last_error = f"could not parse Bandit output: {exc}"
                continue
        last_error = proc.stderr.strip() or f"exit code {proc.returncode}"
    if "No module named bandit" in last_error or "No such file" in last_error or not last_error:
        raise StaticToolError("Bandit is not installed. Install it with: pip install bandit")
    raise StaticToolError(f"Bandit failed: {last_error[:400]}")


# --------------------------------------------------------------------------- Semgrep (optional)
def semgrep_available() -> bool:
    return shutil.which("semgrep") is not None


def run_semgrep(path: str | Path, config: str = "p/python", lines: Optional[list[str]] = None,
                timeout: int = 180) -> list[Candidate]:
    """Optional second analyser. Returns [] (never raises) if Semgrep is missing or fails."""
    if not semgrep_available():
        log.info("Semgrep not installed - skipping")
        return []
    try:
        proc = subprocess.run(["semgrep", "--config", config, "--json", "--quiet", "--metrics=off", str(path)],
                              capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout)
        data = json.loads(proc.stdout or "{}")
    except Exception as exc:  # noqa: BLE001 - optional tool must never break the run
        log.warning("Semgrep failed, skipping: %s", exc)
        return []
    out: list[Candidate] = []
    sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
    for res in data.get("results", []):
        meta = res.get("extra", {}).get("metadata", {}) or {}
        cwes = meta.get("cwe") or []
        cwes = [cwes] if isinstance(cwes, str) else cwes
        ids = [int(m.group(1)) for c in cwes if (m := re.search(r"CWE-(\d+)", str(c)))]
        cwe = next((c for c in ids if c in TARGET_CWES), None)
        if cwe is None:
            continue
        line = int(res.get("start", {}).get("line", 0))
        out.append(Candidate(
            file=str(path), line=line, rule_id=str(res.get("check_id", "semgrep")).split(".")[-1],
            test_name=str(res.get("check_id", "")), cwe=cwe,
            severity=sev_map.get(str(res.get("extra", {}).get("severity", "")).upper(), "MEDIUM"),
            confidence=str(meta.get("confidence", "MEDIUM")).upper(),
            code_snippet=_line_text(lines or [], line), message=str(res.get("extra", {}).get("message", "")),
            tool="semgrep",
        ))
    return out


# --------------------------------------------------------------------------- custom CWE-22 rule
_INPUT_MARKERS = re.compile(r"\brequest\.|\binput\s*\(|\bsys\.argv\b|\bparse_args\s*\(")
_PATH_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    ("VL-PT-OPEN", "path_traversal_open",
     re.compile(r"(?<![\w.])open\(\s*(?![rbuRBU]{0,2}['\"])"),
     "open() is called with a non-constant path in a file that reads user input."),
    ("VL-PT-SENDFILE", "path_traversal_send_file",
     re.compile(r"\bsend_file\(\s*(?![rbuRBU]{0,2}['\"])"),
     "send_file() is called with a non-constant path."),
    ("VL-PT-JOIN", "path_traversal_join_request",
     re.compile(r"os\.path\.join\([^)]*(?:request\.|input\s*\(|sys\.argv)"),
     "os.path.join() combines a base directory with request/user input."),
]
#: A function that resolves the path and checks the prefix (or strips directories)
#: is treated as guarded, like a Semgrep ``pattern-not-inside`` clause.
_PATH_GUARDS = [
    re.compile(r"(?:realpath|abspath|resolve)\s*\(.*?(?:startswith|is_relative_to|commonpath)", re.S),
    re.compile(r"\bsecure_filename\s*\("),
    re.compile(r"os\.path\.basename\s*\("),
]


def custom_path_traversal_rule(source: str, file: str) -> list[Candidate]:
    """Small regex rule for CWE-22: open()/send_file() with a user-influenced path."""
    if not _INPUT_MARKERS.search(source):
        return []  # the path can only be user-controlled if the file reads user input
    lines = source.splitlines()
    tree = safe_parse(source)
    out: list[Candidate] = []
    for n, text in enumerate(lines, start=1):
        code = text.split("#", 1)[0]
        if not code.strip():
            continue
        for rule_id, name, pattern, message in _PATH_RULES:
            if not pattern.search(code):
                continue
            func = find_enclosing_function(tree, n)
            body = "\n".join(lines[node_span(func)[0] - 1:node_span(func)[1]]) if func else code
            if any(g.search(body) for g in _PATH_GUARDS):
                continue
            confidence = "MEDIUM" if _INPUT_MARKERS.search(body) else "LOW"
            out.append(Candidate(file=file, line=n, rule_id=rule_id, test_name=name, cwe=22,
                                 severity="MEDIUM", confidence=confidence, code_snippet=text.strip(),
                                 message=message, tool="vulnlens-regex"))
            break  # one custom hit per line is enough
    return out


# --------------------------------------------------------------------------- merge
def merge_candidates(candidates: Iterable[Candidate]) -> list[Candidate]:
    """De-duplicate by (line, CWE); keep the strongest alert, remember the others' rules."""
    merged: dict[tuple[int, int], Candidate] = {}
    for cand in candidates:
        key = (cand.line, cand.cwe)
        best = merged.get(key)
        if best is None:
            merged[key] = cand
            continue
        stronger = (RANK.get(cand.severity, 0), RANK.get(cand.confidence, 0), _RULE_PRIORITY.get(cand.rule_id, 0)) > \
                   (RANK.get(best.severity, 0), RANK.get(best.confidence, 0), _RULE_PRIORITY.get(best.rule_id, 0))
        keep, other = (cand, best) if stronger else (best, cand)
        keep.related_rules = sorted({*keep.related_rules, *other.related_rules, other.rule_id} - {keep.rule_id})
        merged[key] = keep
    return sorted(merged.values(), key=lambda c: (c.line, c.cwe))


def run_static_tools(path: str | Path, include_import_alerts: bool = True, use_semgrep: bool = False,
                     semgrep_config: str = "p/python") -> list[Candidate]:
    """C <- merge(static_tools(F)): Bandit + optional Semgrep + custom CWE-22 rule."""
    path = Path(path)
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    found = parse_bandit_json(run_bandit(path), str(path), lines)
    if use_semgrep:
        found += run_semgrep(path, semgrep_config, lines)
    found += custom_path_traversal_rule(source, str(path))
    if not include_import_alerts:
        found = [c for c in found if not c.is_import_alert]
    return merge_candidates(found)
