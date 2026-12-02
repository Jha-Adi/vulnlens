"""M3: function extraction, original line numbers, sink/source markers, budget."""
from __future__ import annotations

from vulnlens.context_builder import SINK_MARKER, build_context

SOURCE = '''import os
from flask import request


class Admin:
    """Admin helpers."""

    def helper(self):
        return 1

    def run(self, extra):
        cmd = request.args.get("cmd")
        full = cmd + extra
        os.system(full)
        return True


def top():
    run_it = Admin()
    return run_it.run("x")
'''


def test_extracts_smallest_enclosing_method():
    ctx = build_context(SOURCE, 14, "a.py")
    assert ctx.function_name == "run"
    assert (ctx.start_line, ctx.end_line) == (11, 15)
    assert (ctx.fix_start, ctx.fix_end) == (11, 15)
    assert ctx.params == ["extra"]


def test_numbered_lines_keep_original_numbers_and_mark_sink():
    ctx = build_context(SOURCE, 14, "a.py")
    rows = ctx.numbered_code.splitlines()
    assert rows[0].startswith("  11 |     def run(self, extra):")
    sink_rows = [r for r in rows if SINK_MARKER in r]
    assert len(sink_rows) == 1 and sink_rows[0].startswith("  14 |         os.system(full)")
    assert any(r.startswith("  12 |") and "SOURCE (HTTP request)" in r for r in rows)


def test_detects_sources_and_call_sites():
    ctx = build_context(SOURCE, 14, "a.py")
    kinds = {s.kind for s in ctx.sources}
    assert "HTTP request" in kinds
    assert any(k.startswith("function parameter") for k in kinds)
    assert [s.line for s in ctx.external_sources] == [12]
    assert [c.line for c in ctx.call_sites] == [20]


def test_module_level_falls_back_to_window():
    lines = [f"x{i} = {i}" for i in range(1, 41)]
    lines[19] = "os.system(x1)"
    ctx = build_context("\n".join(lines) + "\n", 20, "m.py")
    assert ctx.function_name is None
    assert (ctx.start_line, ctx.end_line) == (5, 35)       # +/- 15 lines
    assert (ctx.fix_start, ctx.fix_end) == (20, 20)        # just that statement


def test_character_budget_is_enforced():
    body = "\n".join(f"    v{i} = 'padding padding padding padding padding' + str({i})" for i in range(300))
    source = f"import os\n\ndef big(a):\n{body}\n    os.system(a)\n"
    sink = 3 + 300 + 1
    ctx = build_context(source, sink, "big.py", char_budget=2000)
    assert ctx.truncated
    assert len(ctx.numbered_code) <= 2000
    assert SINK_MARKER in ctx.numbered_code
    assert "def big(a):" in ctx.numbered_code      # header kept
    assert "lines omitted" in ctx.numbered_code


def test_syntax_error_still_returns_window():
    ctx = build_context("def broken(:\n    os.system(x)\n", 2, "b.py")
    assert ctx.function_name is None and SINK_MARKER in ctx.numbered_code
