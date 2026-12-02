"""M3 - Context builder.

Given a file and a flagged line, return the code the LLM needs to judge the
alert: the smallest enclosing function (via Python's ``ast``), or +/-15 lines
for module-level code. Lines keep their ORIGINAL file numbers, the flagged sink
is marked ``# <-- SINK (static tool)`` and likely user-input lines are marked
``# <-- SOURCE``. The result is trimmed to a character budget.

Simplification vs. the full design (report M1/M3): we use ``ast`` instead of
tree-sitter and slice one function plus its call sites, not a full call graph.
"""
from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field
from typing import Optional

SINK_MARKER = "# <-- SINK (static tool)"
SOURCE_MARKER = "# <-- SOURCE"
MARKER_SEPARATOR = "  # <-- "  # used by parsers (e.g. the mock LLM) to strip markers again
FALLBACK_RADIUS = 15
MAX_LINE_CHARS = 300

#: Regexes for typical untrusted-data sources -> human-readable kind.
SOURCE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\binput\s*\("), "user input()"),
    (re.compile(r"\brequest\.(?:args|form|values|json|files|cookies|headers|data|"
                r"get_json|get_data|stream|query_params|body|GET|POST)\b"), "HTTP request"),
    (re.compile(r"\bsys\.argv\b"), "command-line argument"),
    (re.compile(r"\bparse(?:_known)?_args\s*\("), "command-line argument"),
    (re.compile(r"\.recv\s*\(|\burlopen\s*\(|\brequests\.(?:get|post)\s*\("), "network data"),
    (re.compile(r"\bos\.environ\b|\bos\.getenv\s*\("), "environment variable"),
]
#: Source kinds that are "clearly external input" (used by the severity rules).
EXTERNAL_KINDS = {"user input()", "HTTP request", "command-line argument", "network data"}


@dataclass
class SourceHint:
    """A line that likely introduces untrusted data."""

    line: int
    text: str
    kind: str
    external: bool


@dataclass
class CodeContext:
    """Code slice shown to the LLM for one candidate."""

    file: str
    sink_line: int
    start_line: int            # first line shown (original numbering)
    end_line: int              # last line shown
    fix_start: int             # region the remediation step may rewrite
    fix_end: int
    function_name: Optional[str]
    params: list[str]
    numbered_code: str
    sources: list[SourceHint] = field(default_factory=list)
    call_sites: list[SourceHint] = field(default_factory=list)
    truncated: bool = False

    @property
    def external_sources(self) -> list[SourceHint]:
        return [s for s in self.sources if s.external]

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("numbered_code", None)
        return data


# --------------------------------------------------------------------------- ast helpers
def safe_parse(source: str) -> Optional[ast.Module]:
    """Parse source code, returning None on a syntax error instead of raising."""
    try:
        return ast.parse(source)
    except (SyntaxError, ValueError):
        return None


def node_span(node: ast.AST) -> tuple[int, int]:
    """(first line incl. decorators, last line) of a statement node."""
    start = node.lineno  # type: ignore[attr-defined]
    for deco in getattr(node, "decorator_list", []) or []:
        start = min(start, deco.lineno)
    end = getattr(node, "end_lineno", None) or start
    return start, end


def find_enclosing_function(tree: Optional[ast.Module], line: int) -> Optional[ast.AST]:
    """Smallest (innermost) function or method whose span contains ``line``."""
    if tree is None:
        return None
    best: Optional[ast.AST] = None
    best_size = 10**9
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start, end = node_span(node)
            if start <= line <= end and (end - start) < best_size:
                best, best_size = node, end - start
    return best


def find_top_level_statement(tree: Optional[ast.Module], line: int) -> Optional[tuple[int, int]]:
    """Span of the module-level statement that contains ``line``."""
    if tree is None:
        return None
    for node in tree.body:
        start, end = node_span(node)
        if start <= line <= end:
            return start, end
    return None


def function_params(node: ast.AST) -> list[str]:
    """Parameter names of a function, without ``self``/``cls``."""
    args = node.args  # type: ignore[attr-defined]
    names = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
    if args.vararg:
        names.append(args.vararg.arg)
    if args.kwarg:
        names.append(args.kwarg.arg)
    return [n for n in names if n not in ("self", "cls")]


# --------------------------------------------------------------------------- sources
def classify_source(text: str) -> Optional[str]:
    """Return the source kind if the line reads untrusted data, else None."""
    code = text.split("#", 1)[0]
    for pattern, kind in SOURCE_PATTERNS:
        if pattern.search(code):
            return kind
    return None


def detect_sources(lines: list[str], start: int, end: int,
                   func_node: Optional[ast.AST]) -> list[SourceHint]:
    """Find likely sources in lines start..end (1-based, inclusive)."""
    hints: list[SourceHint] = []
    if func_node is not None:
        params = function_params(func_node)
        if params:
            def_line = func_node.lineno  # type: ignore[attr-defined]
            hints.append(SourceHint(def_line, lines[def_line - 1].strip(),
                                    f"function parameter(s): {', '.join(params)}", False))
    for n in range(start, end + 1):
        kind = classify_source(lines[n - 1])
        if kind:
            hints.append(SourceHint(n, lines[n - 1].strip(), kind, kind in EXTERNAL_KINDS))
    return hints


def find_call_sites(lines: list[str], func_name: str, span: tuple[int, int],
                    limit: int = 3) -> list[SourceHint]:
    """Lines outside the function that call it (a one-level caller slice)."""
    pattern = re.compile(rf"(?<![\w]){re.escape(func_name)}\s*\(")
    sites: list[SourceHint] = []
    for n, text in enumerate(lines, start=1):
        if span[0] <= n <= span[1] or text.lstrip().startswith(("def ", "async def ", "#")):
            continue
        if pattern.search(text):
            kind = classify_source(text) or "call site"
            sites.append(SourceHint(n, text.strip(), kind, kind in EXTERNAL_KINDS))
            if len(sites) >= limit:
                break
    return sites


# --------------------------------------------------------------------------- numbering
def _format_line(n: int, text: str, sink_line: int, source_kinds: dict[int, str]) -> str:
    text = text.rstrip("\n")
    if len(text) > MAX_LINE_CHARS:
        text = text[:MAX_LINE_CHARS] + " ..."
    markers = []
    if n in source_kinds:
        markers.append(f"SOURCE ({source_kinds[n]})")
    if n == sink_line:
        markers.append("SINK (static tool)")
    suffix = "".join(f"  # <-- {m}" for m in markers)
    return f"{n:>4} | {text}{suffix}"


def number_lines(lines: list[str], start: int, end: int, sink_line: int,
                 source_kinds: dict[int, str], budget: int) -> tuple[str, bool]:
    """Render lines start..end with original numbers; trim around the sink to fit ``budget``."""
    rendered = {n: _format_line(n, lines[n - 1], sink_line, source_kinds) for n in range(start, end + 1)}
    full = "\n".join(rendered[n] for n in range(start, end + 1))
    if len(full) <= budget:
        return full, False

    # Too long: keep the header line, the sink, source lines and a window around the
    # sink that is as wide as the budget allows.
    must_keep = {start, sink_line} | {n for n in source_kinds if start <= n <= end}
    radius = max(sink_line - start, end - sink_line)
    while radius > 0:
        keep = sorted(must_keep | {n for n in range(max(start, sink_line - radius),
                                                    min(end, sink_line + radius) + 1)})
        text = _join_with_gaps(rendered, keep)
        if len(text) <= budget:
            return text, True
        radius = radius // 2 if radius > 8 else radius - 1
    return _join_with_gaps(rendered, sorted(must_keep))[:budget], True


def _join_with_gaps(rendered: dict[int, str], keep: list[int]) -> str:
    out: list[str] = []
    previous = None
    for n in keep:
        if previous is not None and n > previous + 1:
            out.append(f"     ... | ({n - previous - 1} lines omitted)")
        out.append(rendered[n])
        previous = n
    return "\n".join(out)


# --------------------------------------------------------------------------- main entry
def build_context(source: str, line: int, file: str = "<memory>",
                  char_budget: int = 6000) -> CodeContext:
    """Build the LLM context for a candidate on ``line`` of ``source``."""
    lines = source.splitlines() or [""]
    line = max(1, min(line, len(lines)))
    tree = safe_parse(source)
    func = find_enclosing_function(tree, line)

    if func is not None:
        start, end = node_span(func)
        fix_start, fix_end = start, end
        name: Optional[str] = func.name  # type: ignore[attr-defined]
        params = function_params(func)
    else:
        start = max(1, line - FALLBACK_RADIUS)
        end = min(len(lines), line + FALLBACK_RADIUS)
        stmt = find_top_level_statement(tree, line)
        fix_start, fix_end = stmt if stmt else (line, line)
        name, params = None, []

    sources = detect_sources(lines, start, end, func)
    # Only mark external-input lines and non-def parameter hints inside the window.
    source_kinds = {s.line: s.kind for s in sources if not s.kind.startswith("function parameter")}
    if func is not None and not any(s.external for s in sources) and params:
        source_kinds[func.lineno] = "function parameter"  # type: ignore[attr-defined]
    call_sites = find_call_sites(lines, name, (start, end)) if name else []

    numbered, truncated = number_lines(lines, start, end, line, source_kinds, char_budget)
    return CodeContext(
        file=file, sink_line=line, start_line=start, end_line=end,
        fix_start=fix_start, fix_end=fix_end, function_name=name, params=params,
        numbered_code=numbered, sources=sources, call_sites=call_sites, truncated=truncated,
    )


def region_text(source: str, start: int, end: int) -> str:
    """Raw source lines start..end (1-based, inclusive)."""
    lines = source.splitlines()
    return "\n".join(lines[start - 1:end])
