"""Deterministic offline stand-in for an LLM (the ``mock`` provider).

It receives exactly the prompt a real model would get, re-reads the numbered
code from it and applies simple taint heuristics (source -> assignments ->
sink, plus known sanitiser patterns) to produce the same strict JSON. For fix
prompts it applies a template rewrite per CWE.

To exercise self-consistency (S) and evidence validation (E), runs with
temperature > 0 add *seeded* noise: on ambiguous cases a run may flip its
verdict and cite made-up lines, as small models do. Everything is seeded from
a hash of the prompt, so results are reproducible.

The mock is NOT a measure of LLM quality. It exists so that the pipeline, the
tests and the demo run with no model and no internet access.
"""
from __future__ import annotations

import hashlib
import json
import keyword
import random
import re
from dataclasses import dataclass
from typing import Optional

from .context_builder import EXTERNAL_KINDS, MARKER_SEPARATOR, classify_source

_NUMBERED = re.compile(r"^\s*(\d+) \| ?(.*)$")
_TASK = re.compile(r"possible CWE-(\d+) at line (\d+)")
_CALL_SITE = re.compile(r"^- line (\d+): (.*)$")
_STRING = re.compile(r"(?P<prefix>(?<![\w])[rRbBuUfF]{1,2})?(?P<q>\"\"\"|'''|\"|')(?P<body>.*?)(?<!\\)(?P=q)")
_ASSIGN = re.compile(r"^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::\s*[^=]+)?(?:\+|-)?=(?!=)\s*(.+)$")
_WHITELIST = re.compile(r"\b[A-Z][A-Z0-9_]{2,}\s*(?:\.get\s*\(|\[)")
_SINK_NAMES = re.compile(r"os\.system|os\.popen|subprocess\.\w+|\.execute(?:script)?|pickle\.loads?|"
                         r"yaml\.(?:unsafe_)?load|marshal\.loads?|send_file|os\.remove|(?<![\w.])open")

#: guard lines (an if-check etc.) that neutralise taint, per CWE
_GUARDS: dict[int, re.Pattern[str]] = {
    78: re.compile(r"\b(?:fullmatch|match)\s*\(|\bnot\s+in\b|\bin\s+[A-Z_]{2,}\b|shlex\.quote\s*\(|\.isalnum\(\)"),
    89: re.compile(r"\b(?:fullmatch|match)\s*\(|\bnot\s+in\b|\bin\s+[A-Z_]{2,}\b|\.isdigit\(\)"),
    22: re.compile(r"\b(?:startswith|is_relative_to|commonpath)\s*\(|secure_filename\s*\(|basename\s*\(|['\"]\.\.['\"]\s+in\b"),
    502: re.compile(r"hmac\.compare_digest\s*\(|\.verify\s*\("),
}
#: right-hand sides that produce a clean value from a tainted one
_SANITISING_RHS: dict[int, re.Pattern[str]] = {
    78: re.compile(r"shlex\.quote\s*\("),
    89: re.compile(r"^\s*(?:int|float)\s*\("),
    22: re.compile(r"secure_filename\s*\(|os\.path\.basename\s*\("),
    502: re.compile(r"(?!x)x"),
}
_PAYLOAD = {78: "extra shell commands (for example `; rm -rf /`)",
            89: "SQL such as `' OR '1'='1` and read or change other rows",
            22: "`../` sequences and read files outside the intended directory",
            502: "a crafted payload that executes code while it is deserialised"}
_THING = {78: "shell command", 89: "SQL statement", 22: "file path", 502: "deserialised object"}
_RELATED_CWE = {78: 77, 89: 943, 22: 73, 502: 94}  # plausible confusions for noisy runs
_NOT_VARS = {"True", "False", "None", "self", "cls", "print", "len", "str", "int", "dict", "list"}


@dataclass
class _Analysis:
    verdict: str
    source_line: Optional[int]
    sink_line: int
    sanitizer_line: Optional[int]
    tainted_variable: Optional[str]
    explanation: str
    confidence: float
    ambiguity: float  # probability that a sampled run disagrees


# =========================================================================== public entry
def respond(prompt: str, temperature: float = 0.0, seed: Optional[int] = None, noise: float = 0.0) -> str:
    """Return a reply for a judge prompt (JSON) or a fix prompt (```python block).

    ``noise`` is added to each case's ambiguity (``mock-noisy`` uses 0.3) to
    simulate a less reliable model; it only matters for sampled runs (k > 1).
    """
    if prompt.lstrip().startswith("PATCH REQUEST"):
        return _respond_fix(prompt)
    return _respond_judge(prompt, temperature, seed, noise)


# =========================================================================== small parsers
def _strip_strings(code: str) -> str:
    """Blank out plain string literals but keep the {expressions} of f-strings."""
    def repl(m: re.Match[str]) -> str:
        if "f" in (m.group("prefix") or "").lower():
            return " " + " ".join(re.findall(r"\{([^{}]*)\}", m.group("body"))) + " "
        return '""'
    return _STRING.sub(repl, code.split(" #", 1)[0] if '"' not in code and "'" not in code else code)


def _names(code: str) -> list[str]:
    """Variable-like identifiers: not attributes, not kwargs, not keywords/builtins."""
    stripped = _strip_strings(code)
    out = []
    for m in re.finditer(r"(?<![\w.])([A-Za-z_]\w*)", stripped):
        name, rest = m.group(1), stripped[m.end():]
        if keyword.iskeyword(name) or name in _NOT_VARS:
            continue
        if re.match(r"\s*=(?!=)", rest):  # keyword argument name
            continue
        out.append(name)
    return out


def _local_names(code: str) -> list[str]:
    """Names that are used as values (not called, not used as module/object prefixes)."""
    stripped = _strip_strings(code)
    out = []
    for name in _names(code):
        if re.search(rf"(?<![\w.]){re.escape(name)}\s*[.(]", stripped) and \
                not re.search(rf"(?<![\w.]){re.escape(name)}(?!\s*[.(\w])", stripped):
            continue  # only ever used as `name.attr` or `name(...)`: a module / helper / object
        out.append(name)
    return out


def _match_paren(text: str, open_idx: int) -> int:
    """Index of the bracket closing the one at ``open_idx`` (string-aware); -1 if none."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack, quote = [], ""
    i = open_idx
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch in pairs:
            stack.append(pairs[ch])
        elif stack and ch == stack[-1]:
            stack.pop()
            if not stack:
                return i
        i += 1
    return -1


def _first_arg(args: str) -> tuple[str, int]:
    """First top-level argument of an argument string and its end index."""
    depth, quote = 0, ""
    for i, ch in enumerate(args):
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return args[:i].strip(), i
    return args.strip(), len(args)


def _statement(code: dict[int, str], start: int) -> str:
    """The sink line plus continuation lines while brackets are open."""
    text, n = code.get(start, ""), start
    while text.count("(") + text.count("[") > text.count(")") + text.count("]") and (n + 1) in code:
        n += 1
        text += " " + code[n].strip()
    return text


def _rhs(stmt: str) -> str:
    m = _ASSIGN.match(stmt)
    return m.group(2) if m else stmt


def _sink_desc(stmt: str) -> str:
    m = _SINK_NAMES.search(stmt)
    return f"`{m.group().lstrip('.')}()`" if m else "the flagged call"


# =========================================================================== judging
def _parse_judge_prompt(prompt: str) -> tuple[int, int, dict[int, str], list[str]]:
    task = _TASK.search(prompt)
    cwe, line = (int(task.group(1)), int(task.group(2))) if task else (0, 0)
    code: dict[int, str] = {}
    call_sites: list[str] = []
    in_calls = False
    for row in prompt.splitlines():
        if row.startswith("CALL SITES OF THIS FUNCTION"):
            in_calls = True
            continue
        if in_calls:
            m = _CALL_SITE.match(row)
            if m:
                call_sites.append(m.group(2))
            elif row.strip() and not row.startswith("- none"):
                in_calls = False
            continue
        m = _NUMBERED.match(row)
        if m:
            code[int(m.group(1))] = m.group(2).split(MARKER_SEPARATOR)[0]
    return cwe, line, code, call_sites


def _def_info(code: dict[int, str]) -> tuple[Optional[int], list[str]]:
    for n in sorted(code):
        m = re.match(r"\s*(?:async\s+)?def\s+\w+\s*\((.*)", code[n])
        if m:
            text, k = m.group(1), n
            while ")" not in text and (k + 1) in code:
                k += 1
                text += code[k]
            params = []
            for part in text.split(")")[0].split(","):
                name = part.strip().lstrip("*").split(":")[0].split("=")[0].strip()
                if name and name not in ("self", "cls", "/"):
                    params.append(name)
            return n, params
    return None, []


def _analyse(cwe: int, sink: int, code: dict[int, str], call_sites: list[str]) -> _Analysis:
    """Rule-of-thumb taint analysis over the numbered code."""
    stmt = _statement(code, sink)
    desc = _sink_desc(stmt)
    payload, thing = _PAYLOAD.get(cwe, "malicious input"), _THING.get(cwe, "operation")

    # 1. import-only alert
    if stmt.lstrip().startswith(("import ", "from ")):
        return _Analysis("NOT_VULNERABLE", None, sink, None, None,
                         f"Line {sink} only imports a module. No data reaches a dangerous call here; "
                         f"the actual calls are judged separately.", 0.95, 0.0)

    # 2. taint propagation from sources/parameters down to the sink
    def_line, params = _def_info(code)
    tainted: dict[str, tuple[int, str, str]] = {}  # var -> (origin line, kind, root variable)
    sanitized: dict[str, int] = {}
    guards: list[int] = []
    assigned: set[str] = set()
    constant_calls = call_sites and all(not _local_names(c.split("(", 1)[-1]) for c in call_sites)
    if def_line is not None and not constant_calls:
        for p in params:
            tainted[p] = (def_line, "function parameter", p)
    guard_re, sanit_re = _GUARDS.get(cwe), _SANITISING_RHS.get(cwe)

    for n in sorted(k for k in code if k < sink):
        text = code[n]
        bare = text.strip()
        if not bare or bare.startswith(("def ", "async def ", "@", "#", '"""', "'''")):
            continue
        kind = classify_source(text)
        assign = _ASSIGN.match(text)
        if assign and not bare.startswith(("if ", "elif ", "while ", "return ", "with ", "for ")):
            targets = [t.strip() for t in assign.group(1).split(",")]
            rhs = assign.group(2)
            assigned.update(targets)
            rhs_names = _local_names(rhs)
            hit = [v for v in rhs_names if v in tainted]
            clean = bool(_WHITELIST.search(rhs) or (sanit_re and sanit_re.search(rhs))
                         or re.match(r"\s*(?:int|float)\s*\(", rhs))
            for t in targets:
                if (kind in EXTERNAL_KINDS or hit) and clean:
                    sanitized[t] = n
                    tainted.pop(t, None)
                elif kind in EXTERNAL_KINDS:
                    tainted[t] = (n, kind, t)
                elif hit:
                    tainted[t] = tainted[hit[0]]
                elif any(v in sanitized for v in rhs_names):
                    sanitized[t] = next(sanitized[v] for v in rhs_names if v in sanitized)
                else:
                    tainted.pop(t, None)
        elif guard_re and guard_re.search(text) and (cwe == 502 or any(v in tainted for v in _local_names(text))):
            guards.append(n)

    # 3. what reaches the sink?
    sink_names = _local_names(re.sub(r"\bas\s+[A-Za-z_]\w*", "", _rhs(stmt)))  # drop `with ... as fh`
    direct = classify_source(stmt)
    hits = [v for v in sink_names if v in tainted]
    clean_hits = [v for v in sink_names if v in sanitized]
    unknown = [v for v in sink_names if v not in tainted and v not in sanitized and v not in assigned
               and v not in params and not v.isupper()]
    if direct in EXTERNAL_KINDS:
        m = re.search(r"request\.[\w.]+|input|sys\.argv", stmt)
        var, origin, kind = (m.group() if m else "input"), sink, direct
        root = var
    elif hits:
        var = hits[0]
        origin, kind, root = tainted[var]
    else:
        var, origin, kind, root = None, None, "", None

    # 4. CWE-specific safe sink forms
    safe_form = None
    if cwe == 78 and re.search(r"\(\s*\[", stmt) and not re.search(r"shell\s*=\s*True", stmt):
        safe_form = "passes an argument list without shell=True, so no shell parses the input"
    elif cwe == 89 and re.search(r"execute\w*\(\s*[\"'][^\"']*(?:\?|%s)[^\"']*[\"']\s*,", stmt) \
            and not re.search(r"\bf[\"']", stmt.split("execute", 1)[-1].split(",", 1)[0]):
        safe_form = "uses a parameterised query, so the driver escapes the value"
    elif cwe == 502 and re.search(r"safe_load|SafeLoader|json\.loads?", stmt):
        safe_form = "uses a data-only loader that cannot build arbitrary objects"

    sink_cited = sink
    if cwe == 89 and _ASSIGN.match(stmt):  # follow the query variable to the execute() call
        qvar = _ASSIGN.match(stmt).group(1).strip()
        if re.search(rf"execute\w*\(\s*{re.escape(qvar)}\b", code.get(sink + 1, "")):
            sink_cited = sink + 1
    where = (f"the SQL string on line {sink}, which `execute()` runs on line {sink_cited}"
             if sink_cited != sink else f"{desc} on line {sink}")
    via = f"`{var}`" if root == var else f"`{var}` (built from `{root}`)"

    # 5. decide
    if var is not None:
        guard = next((g for g in guards if origin is None or g >= origin), None)
        if guard is not None:
            amb = 0.35 if cwe == 502 else 0.2
            return _Analysis("NOT_VULNERABLE", origin, sink_cited, guard, var,
                             f"{via} comes from {kind} (line {origin}), but line {guard} checks it "
                             f"(`{code[guard].strip()}`) before it reaches {where}, so an attacker "
                             f"cannot control the {thing}.", 0.8, amb)
        if safe_form:
            return _Analysis("NOT_VULNERABLE", origin, sink_cited, sink, var,
                             f"{via} comes from {kind} (line {origin}), but the call on line {sink} {safe_form}.",
                             0.8, 0.2)
        external = kind in EXTERNAL_KINDS
        return _Analysis("VULNERABLE", origin, sink_cited, None, var,
                         f"{via} comes from {kind} on line {origin} and reaches {where} with no "
                         f"validation or escaping, so an attacker can inject {payload}.",
                         0.9 if external else 0.65, 0.05 if external else 0.3)
    if clean_hits:
        v = clean_hits[0]
        src = next((n for n in sorted(code) if n < sanitized[v] and classify_source(code[n]) in EXTERNAL_KINDS), None)
        src_var = (_ASSIGN.match(code[src]).group(1).split(",")[0].strip()
                   if src and _ASSIGN.match(code[src]) else v)
        return _Analysis("NOT_VULNERABLE", src, sink_cited, sanitized[v], src_var,
                         f"The value used at line {sink} (`{v}`) is produced on line {sanitized[v]} "
                         f"(`{code[sanitized[v]].strip()}`), which only allows fixed, known-safe values, so user "
                         f"input never reaches the {thing} directly.", 0.8, 0.2)
    if unknown:
        return _Analysis("VULNERABLE", None, sink_cited, None, unknown[0],
                         f"The value at {desc} on line {sink} comes from `{unknown[0]}`, whose origin is not "
                         f"visible in this code; if it can be attacker-controlled the call is exploitable.",
                         0.5, 0.45)
    return _Analysis("NOT_VULNERABLE", None, sink_cited, None, None,
                     f"Only hard-coded constants reach {desc} on line {sink}; no user-controlled data flows "
                     f"into the {thing}, so the alert is a false positive.", 0.9, 0.05)


def _respond_judge(prompt: str, temperature: float, seed: Optional[int], noise: float = 0.0) -> str:
    cwe, line, code, call_sites = _parse_judge_prompt(prompt)
    if not code or line not in code:
        return json.dumps({"verdict": "VULNERABLE", "cwe": cwe or None, "source_line": None, "sink_line": line,
                           "sanitizer_line": None, "tainted_variable": None,
                           "explanation": "Could not read the code from the prompt.", "confidence_self": 0.2})
    a = _analyse(cwe, line, code, call_sites)
    answer = {"verdict": a.verdict, "cwe": cwe, "source_line": a.source_line, "sink_line": a.sink_line,
              "sanitizer_line": a.sanitizer_line, "tainted_variable": a.tainted_variable,
              "explanation": a.explanation, "confidence_self": a.confidence}

    if temperature > 0 and seed is not None:
        digest = hashlib.sha256(f"{prompt}|{seed}".encode()).hexdigest()
        rng = random.Random(int(digest[:16], 16))
        answer["confidence_self"] = round(max(0.05, min(0.99, a.confidence + rng.uniform(-0.05, 0.05))), 2)
        if rng.random() < min(0.9, a.ambiguity + noise):  # this run disagrees and makes up its evidence
            desc = _sink_desc(_statement(code, line))
            if a.verdict == "NOT_VULNERABLE":
                answer.update(verdict="VULNERABLE", source_line=max(code) + rng.randint(3, 25),
                              tainted_variable=rng.choice(["data", "user_input", "payload", "value"]),
                              sanitizer_line=None,
                              explanation=(f"The value reaching {desc} looks user-controlled and I could not "
                                           f"confirm that the check on the path is sufficient, so it may be "
                                           f"exploitable."))
            else:
                answer.update(verdict="NOT_VULNERABLE", sanitizer_line=rng.choice(sorted(code)),
                              explanation="The input seems to be validated before it is used, so this call is "
                                          "probably safe.")
            if rng.random() < 0.5:
                answer["cwe"] = _RELATED_CWE.get(cwe, cwe)
            answer["confidence_self"] = round(rng.uniform(0.35, 0.6), 2)
        text = json.dumps(answer)
        if seed % 2 == 1:  # mimic chatty models: fenced output / leading prose
            return f"```json\n{text}\n```"
        if seed == 2:
            return f"Here is my assessment:\n{text}"
        return text
    return json.dumps(answer)


# =========================================================================== fixes
def _respond_fix(prompt: str) -> str:
    cwe_m = re.search(r"remove the CWE-(\d+)", prompt)
    line_m = re.search(r"vulnerability at line (\d+)", prompt)
    var_m = re.search(r"^Tainted variable: (\S+)", prompt, re.M)
    code_m = re.search(r"ORIGINAL CODE \(lines (\d+)-(\d+)\):\n```python\n(.*?)```", prompt, re.S)
    if not (cwe_m and line_m and code_m):
        return "```python\n# could not parse the request\n```"
    cwe, line, start = int(cwe_m.group(1)), int(line_m.group(1)), int(code_m.group(1))
    lines = code_m.group(3).rstrip("\n").split("\n")
    idx = line - start
    var = var_m.group(1) if var_m and var_m.group(1) != "unknown" else None
    if not 0 <= idx < len(lines):
        return "```python\n" + "\n".join(lines) + "\n```"
    fixer = {78: _fix_cmd, 89: _fix_sql, 22: _fix_path, 502: _fix_deser}.get(cwe)
    imports: list[str] = []
    if fixer:
        lines, imports = fixer(lines, idx, var)
    return "```python\n" + "\n".join(imports + lines) + "\n```"


def _indent(text: str) -> str:
    return text[: len(text) - len(text.lstrip())]


def _fix_cmd(lines: list[str], idx: int, var: Optional[str]) -> tuple[list[str], list[str]]:
    line = lines[idx]
    imports = ["import shlex", "import subprocess"]
    m = re.search(r"os\.(system|popen)\(", line)
    if m:
        close = _match_paren(line, m.end() - 1)
        arg = line[m.end():close]
        tail = line[close + 1:]
        if m.group(1) == "system":
            new = f"subprocess.run(shlex.split({arg}), check=False).returncode"
        else:
            tail = tail.replace(".read()", "", 1)
            new = f"subprocess.run(shlex.split({arg}), capture_output=True, text=True, check=False).stdout"
        line = line[:m.start()] + new + tail
    else:
        m = re.search(r"subprocess\.\w+\(", line)
        if m and re.search(r"shell\s*=\s*True", line):
            close = _match_paren(line, m.end() - 1)
            args = line[m.end():close]
            first, end = _first_arg(args)
            rest = re.sub(r"shell\s*=\s*True", "shell=False", args[end:])
            line = line[:m.end()] + f"shlex.split({first})" + rest + line[close:]
    lines = lines[:idx] + [line] + lines[idx + 1:]
    if var and re.fullmatch(r"[A-Za-z_]\w*", var) and re.search(rf"\b{re.escape(var)}\b", line):
        ind = _indent(line)
        lines[idx:idx] = [f'{ind}if not re.fullmatch(r"[A-Za-z0-9_.:/-]+", {var}):',
                          f'{ind}    raise ValueError("unsafe characters in {var}")']
        imports.insert(0, "import re")
    return lines, imports


def _fix_sql(lines: list[str], idx: int, var: Optional[str]) -> tuple[list[str], list[str]]:
    line = lines[idx]
    params: list[str] = []
    m = re.search(r"\b[fF]([\"'])(.*?)\1", line)
    if m and re.search(r"(?i)\b(select|insert|update|delete)\b", m.group(2)):
        def take(mm: re.Match[str]) -> str:
            params.append(mm.group(1).strip())
            return "?"
        body = re.sub(r"'?\{([^{}]+)\}'?", take, m.group(2))
        line = line[:m.start()] + m.group(1) + body + m.group(1) + line[m.end():]
    else:
        m = re.search(r"([\"'])(.*?)\1\s*%\s*(\([^()]*\)|[\w.]+)", line)
        if m and re.search(r"(?i)\b(select|insert|update|delete)\b", m.group(2)):
            params = [p.strip() for p in m.group(3).strip("()").split(",") if p.strip()]
            body = re.sub(r"'?%[sd]'?", "?", m.group(2))
            line = line[:m.start()] + m.group(1) + body + m.group(1) + line[m.end():]
    if not params:
        return lines, []
    tuple_text = "(" + ", ".join(params) + ",)"
    exe = re.search(r"\.execute\w*\(", line)
    if exe:
        close = _match_paren(line, exe.end() - 1)
        line = line[:close] + f", {tuple_text}" + line[close:]
        return lines[:idx] + [line] + lines[idx + 1:], []
    lines = lines[:idx] + [line] + lines[idx + 1:]
    assign = _ASSIGN.match(line)
    if assign:
        qvar = assign.group(1).strip()
        for j in range(idx + 1, len(lines)):
            call = re.search(rf"\.execute\w*\(\s*{re.escape(qvar)}\s*\)", lines[j])
            if call:
                lines[j] = lines[j][:call.end() - 1] + f", {tuple_text})" + lines[j][call.end():]
                break
    return lines, []


def _fix_path(lines: list[str], idx: int, var: Optional[str]) -> tuple[list[str], list[str]]:
    line = lines[idx]
    m = re.search(r"(?<![\w.])(open|send_file)\(", line)
    if not m:
        return lines, []
    close = _match_paren(line, m.end() - 1)
    args = line[m.end():close]
    first, end = _first_arg(args)
    join = re.search(r"os\.path\.join\(\s*([A-Za-z_][\w.]*|[\"'][^\"']+[\"'])\s*,", first + "\n" + "\n".join(lines))
    prefix = re.match(r"[fF]?([\"'])([^{\"']*)/", first)
    if join:
        base = join.group(1)
    elif prefix:
        base = f"{prefix.group(1)}{prefix.group(2)}{prefix.group(1)}"
    else:
        base = "os.getcwd()"
    ind = _indent(line)
    guard = [f"{ind}_base_dir = os.path.realpath({base})",
             f"{ind}_safe_path = os.path.realpath({first})",
             f"{ind}if not _safe_path.startswith(_base_dir + os.sep):",
             f'{ind}    raise PermissionError("path traversal attempt blocked")']
    new_line = line[:m.end()] + "_safe_path" + args[end:] + line[close:]
    return lines[:idx] + guard + [new_line] + lines[idx + 1:], ["import os"]


def _fix_deser(lines: list[str], idx: int, var: Optional[str]) -> tuple[list[str], list[str]]:
    line = lines[idx]
    imports: list[str] = []
    new = re.sub(r"\b(?:pickle|marshal|cPickle)\.loads\(", "json.loads(", line)
    new = re.sub(r"\b(?:pickle|cPickle)\.load\(", "json.load(", new)
    m = re.search(r"yaml\.(?:unsafe_)?load\(", new)
    if m:
        close = _match_paren(new, m.end() - 1)
        first, _ = _first_arg(new[m.end():close])
        new = new[:m.start()] + f"yaml.safe_load({first})" + new[close + 1:]
    if "json." in new and "json." not in line:
        imports.append("import json")
    return lines[:idx] + [new] + lines[idx + 1:], imports
