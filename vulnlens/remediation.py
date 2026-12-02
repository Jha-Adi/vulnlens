"""M8 - Remediation: ask the LLM for a minimal patch and re-check it.

For a VULNERABLE finding with confidence >= tau:

1. ask the LLM for a patched version of the enclosing function (``fix_prompt``);
2. splice it into a copy of the file and check the result parses (``ast.parse``);
3. re-run the static tools on the patched copy (``recheck``): the fix is
   *verified* if the original rule no longer fires in the patched region and no
   other MEDIUM/HIGH alert of the same CWE appears there;
4. produce a unified diff for the report/UI.
"""
from __future__ import annotations

import ast
import difflib
import logging
import re
import tempfile
import textwrap
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from config import Settings

from .context_builder import CodeContext, region_text, safe_parse
from .knowledge import get_cwe
from .llm_client import LLMClient, LLMError
from .reasoning import Judgement
from .static_analysis import RANK, Candidate, StaticToolError, run_static_tools

log = logging.getLogger(__name__)

FIX_TEMPLATE = """PATCH REQUEST
You are a security engineer. Rewrite the code below to remove the CWE-{cwe} ({name}) vulnerability at line {line} of {filename}.
Tainted variable: {tainted}
Source line: {source}
Why it is vulnerable: {explanation}
Mitigation to apply: {mitigation}

Example of the mitigation:
{example}

Rules:
- Return the COMPLETE patched code for lines {start}-{end} (same function name, signature and decorators), changing as little as possible.
- Keep it valid Python and keep the original indentation style.
- If you need new imports, put them as the first lines of the code block.
- Reply with exactly one ```python code block and nothing else.

ORIGINAL CODE (lines {start}-{end}):
```python
{code}
```"""


@dataclass
class FixResult:
    attempted: bool
    verified: bool = False
    parses: bool = False
    patched_code: str = ""
    diff: str = ""
    remaining_alerts: list[dict[str, Any]] = field(default_factory=list)
    message: str = ""
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("raw", None)
        return data


# --------------------------------------------------------------------------- prompt + parsing
def build_fix_prompt(candidate: Candidate, ctx: CodeContext, judgement: Judgement, source: str) -> str:
    info = get_cwe(candidate.cwe)
    example = (f"Before:\n```python\n{info.example_vulnerable}\n```\nAfter:\n```python\n{info.example_fixed}\n```"
               if info.example_vulnerable else "-")
    src_line = judgement.source_line
    lines = source.splitlines()
    source_desc = f"{src_line}: {lines[src_line - 1].strip()}" if src_line and 0 < src_line <= len(lines) else "unknown"
    return FIX_TEMPLATE.format(
        cwe=candidate.cwe, name=info.name, line=candidate.line, filename=Path(candidate.file).name,
        tainted=judgement.tainted_variable or "unknown", source=source_desc,
        explanation=judgement.explanation, mitigation=info.mitigation, example=example,
        start=ctx.fix_start, end=ctx.fix_end, code=region_text(source, ctx.fix_start, ctx.fix_end),
    )


def extract_code_block(text: str) -> str:
    """Return the first ```python block (or the whole reply if there is none)."""
    match = re.search(r"```(?:python|py|Python)?[ \t]*\n(.*?)```", text, re.S)
    if match:
        return match.group(1)
    match = re.search(r"```(?:python|py|Python)?[ \t]*\n(.*)", text, re.S)  # unterminated fence
    return match.group(1) if match else text


def split_imports(code: str) -> tuple[list[str], str]:
    """Separate leading import lines (added at module top) from the patched region."""
    lines = textwrap.dedent(code).strip("\n").splitlines()
    imports: list[str] = []
    i = 0
    while i < len(lines) and (not lines[i].strip() or re.match(r"(import\s+\w|from\s+[\w.]+\s+import\s)", lines[i])):
        if lines[i].strip():
            imports.append(lines[i].strip())
        i += 1
    return imports, "\n".join(lines[i:])


def _indent_of(text: str) -> str:
    return text[: len(text) - len(text.lstrip())]


def _import_insert_index(source: str) -> int:
    """0-based line index after the last module-level import (or after the docstring)."""
    tree = safe_parse(source)
    if tree is None:
        return 0
    last = 0
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            last = node.end_lineno or node.lineno
        elif (last == 0 and isinstance(node, ast.Expr) and isinstance(getattr(node, "value", None), ast.Constant)
              and isinstance(node.value.value, str)):
            last = node.end_lineno or node.lineno  # module docstring
    return last


def apply_patch(source: str, start: int, end: int, patched_region: str,
                imports: list[str]) -> tuple[str, int, int]:
    """Replace lines start..end with the patch and add missing imports.

    Returns (new_source, new_start, new_end) where the new_* lines locate the
    patched region inside the new source (1-based, inclusive).
    """
    lines = source.splitlines()
    original = lines[start - 1:end]
    indent = _indent_of(original[0]) if original else ""
    body = textwrap.dedent(patched_region).strip("\n").splitlines()
    # keep decorators if the model dropped them
    decorators = [l for l in original if l.strip().startswith("@")]
    if decorators and body and not body[0].lstrip().startswith("@"):
        body = [d[len(indent):] for d in decorators] + body
    patched = [(indent + l) if l.strip() else "" for l in body]

    existing = {l.strip() for l in lines}
    new_imports = [imp for imp in dict.fromkeys(imports) if imp not in existing]
    new_lines = lines[:start - 1] + patched + lines[end:]
    insert_at = _import_insert_index(source)
    if new_imports and insert_at <= start - 1:
        new_lines[insert_at:insert_at] = new_imports
        offset = len(new_imports)
    elif new_imports:
        new_lines[0:0] = new_imports
        offset = len(new_imports)
    else:
        offset = 0
    new_start = start + offset
    new_end = new_start + len(patched) - 1
    return "\n".join(new_lines) + "\n", new_start, new_end


def make_diff(original: str, patched: str, filename: str) -> str:
    return "".join(difflib.unified_diff(original.splitlines(keepends=True), patched.splitlines(keepends=True),
                                        fromfile=f"a/{filename}", tofile=f"b/{filename}", n=2))


# --------------------------------------------------------------------------- recheck
def recheck(patched_source: str, candidate: Candidate, region: tuple[int, int], filename: str,
            settings: Settings) -> tuple[bool, list[Candidate]]:
    """Re-run the static tools on the patched file; True if the original warning is gone."""
    with tempfile.TemporaryDirectory(prefix="vulnlens_fix_") as tmp:
        path = Path(tmp) / f"patched_{filename}"
        path.write_text(patched_source, encoding="utf-8")
        alerts = run_static_tools(path, include_import_alerts=True, use_semgrep=settings.use_semgrep,
                                  semgrep_config=settings.semgrep_config)
    start, end = region
    remaining = [a for a in alerts
                 if a.cwe == candidate.cwe and start - 1 <= a.line <= end + 1
                 and (a.rule_id == candidate.rule_id or RANK.get(a.severity, 0) >= RANK["MEDIUM"])]
    return not remaining, remaining


def generate_fix(llm: LLMClient, candidate: Candidate, ctx: CodeContext, judgement: Judgement,
                 source: str, settings: Settings) -> FixResult:
    """fix <- LLM(fix_prompt); recheck(fix)."""
    filename = Path(candidate.file).name
    prompt = build_fix_prompt(candidate, ctx, judgement, source)
    try:
        raw = llm.generate(prompt, system="You are a careful Python security engineer.",
                           temperature=0.2, seed=0, json_mode=False)
    except LLMError as exc:
        return FixResult(attempted=True, message=f"LLM error while generating the fix: {exc}")

    imports, region = split_imports(extract_code_block(raw))
    if not region.strip():
        return FixResult(attempted=True, raw=raw, message="The model returned no code.")
    patched_source, new_start, new_end = apply_patch(source, ctx.fix_start, ctx.fix_end, region, imports)
    diff = make_diff(source, patched_source, filename)
    patched_code = region_text(patched_source, new_start, new_end)

    try:
        ast.parse(patched_source)
    except SyntaxError as exc:
        return FixResult(attempted=True, parses=False, patched_code=patched_code, diff=diff, raw=raw,
                         message=f"Patched file does not parse: {exc.msg} (line {exc.lineno})")
    try:
        verified, remaining = recheck(patched_source, candidate, (new_start, new_end), filename, settings)
    except StaticToolError as exc:
        return FixResult(attempted=True, parses=True, patched_code=patched_code, diff=diff, raw=raw,
                         message=f"Re-scan failed: {exc}")
    if verified:
        message = f"Re-scan: rule {candidate.rule_id} (CWE-{candidate.cwe}) no longer fires in the patched code."
    else:
        message = "Re-scan still reports: " + "; ".join(f"{a.rule_id} line {a.line}" for a in remaining)
    return FixResult(attempted=True, verified=verified, parses=True, patched_code=patched_code, diff=diff,
                     remaining_alerts=[a.to_dict() for a in remaining], message=message, raw=raw)
