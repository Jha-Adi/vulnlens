"""M4 - Knowledge retrieval.

A small local CWE catalogue for the four target weaknesses: name, short
description (paraphrased from MITRE CWE), typical sources/sinks, safe patterns,
a mitigation hint and one vulnerable/fixed example pair that goes into the
prompt. The full design retrieves "similar examples" from a corpus; here it is
one hand-written pair per CWE.
"""
from __future__ import annotations

from dataclasses import dataclass

from config import TARGET_CWES


@dataclass(frozen=True)
class CWEInfo:
    cwe: int
    name: str
    description: str
    sources: tuple[str, ...]
    sinks: tuple[str, ...]
    safe_patterns: tuple[str, ...]
    mitigation: str
    example_vulnerable: str
    example_fixed: str
    base_severity: str

    @property
    def url(self) -> str:
        return f"https://cwe.mitre.org/data/definitions/{self.cwe}.html"

    @property
    def title(self) -> str:
        return f"CWE-{self.cwe}: {self.name}"


_COMMON_SOURCES = ("request.args / request.form / request.cookies / request.data", "input()", "sys.argv",
                   "function parameters that callers fill with external data")

CWE_KB: dict[int, CWEInfo] = {
    78: CWEInfo(
        cwe=78,
        name="OS Command Injection",
        description=("The program builds an operating-system command from externally influenced input and "
                     "runs it through a shell. Shell metacharacters such as ; | & $( ) let an attacker "
                     "append their own commands, which then run with the program's privileges."),
        sources=_COMMON_SOURCES,
        sinks=("os.system()", "os.popen()", "subprocess.*(..., shell=True)", "commands.getoutput()"),
        safe_patterns=("subprocess.run([...]) with an argument LIST and no shell=True",
                       "shlex.quote() on every untrusted argument if a shell is unavoidable",
                       "strict allow-list / regex validation (re.fullmatch) before use",
                       "a hard-coded constant command with no user data"),
        mitigation=("Do not use a shell: call subprocess.run() with a list of arguments and shell=False, "
                    "and validate untrusted values against an allow-list or strict regex first."),
        example_vulnerable=('def ping(host):\n'
                            '    return os.system("ping -c 1 " + host)'),
        example_fixed=('def ping(host):\n'
                       '    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):\n'
                       '        raise ValueError("invalid host")\n'
                       '    return subprocess.run(["ping", "-c", "1", host], check=False).returncode'),
        base_severity="High",
    ),
    89: CWEInfo(
        cwe=89,
        name="SQL Injection",
        description=("The program builds an SQL statement by concatenating or formatting externally "
                     "influenced input into the query text. Quotes and SQL keywords in that input change the "
                     "meaning of the query, letting an attacker read or modify arbitrary data."),
        sources=_COMMON_SOURCES,
        sinks=("cursor.execute(<formatted string>)", "connection.execute(...)", "executescript()",
               "raw SQL built with f-strings, % or +"),
        safe_patterns=("parameterised queries: execute(\"... WHERE x = ?\", (value,))",
                       "identifiers (column/table names) chosen from a constant allow-list",
                       "casting to int() before use", "an ORM query API"),
        mitigation=("Use parameterised queries (placeholders such as ? or %s passed separately to "
                    "execute); pick identifiers such as column names from a fixed allow-list."),
        example_vulnerable=('def get_user(conn, name):\n'
                            '    return conn.execute(f"SELECT * FROM users WHERE name = \'{name}\'").fetchall()'),
        example_fixed=('def get_user(conn, name):\n'
                       '    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()'),
        base_severity="High",
    ),
    22: CWEInfo(
        cwe=22,
        name="Path Traversal",
        description=("The program uses external input to build a file path but does not stop the path from "
                     "leaving the intended directory. Sequences such as ../ or absolute paths let an attacker "
                     "read or overwrite files elsewhere on the system."),
        sources=_COMMON_SOURCES,
        sinks=("open()", "send_file() / send_from_directory()", "os.remove() / shutil.*", "Path.read_text()"),
        safe_patterns=("os.path.realpath() (or Path.resolve()) followed by a prefix check against the base dir",
                       "werkzeug.utils.secure_filename()", "os.path.basename() to drop directory parts",
                       "a fixed allow-list of file names"),
        mitigation=("Resolve the final path with os.path.realpath() and reject it unless it starts with the "
                    "real base directory plus os.sep (or use secure_filename())."),
        example_vulnerable=('def read_doc(name):\n'
                            '    with open(os.path.join(DOC_DIR, name)) as f:\n'
                            '        return f.read()'),
        example_fixed=('def read_doc(name):\n'
                       '    path = os.path.realpath(os.path.join(DOC_DIR, name))\n'
                       '    if not path.startswith(os.path.realpath(DOC_DIR) + os.sep):\n'
                       '        raise PermissionError("path traversal blocked")\n'
                       '    with open(path) as f:\n'
                       '        return f.read()'),
        base_severity="Medium",
    ),
    502: CWEInfo(
        cwe=502,
        name="Deserialization of Untrusted Data",
        description=("The program deserialises data that an attacker can control with a format that can "
                     "rebuild arbitrary objects (pickle, marshal, yaml.load with an unsafe Loader). A crafted "
                     "payload can execute code while it is being loaded."),
        sources=_COMMON_SOURCES + ("cookies, uploaded files, network messages, caches shared with other users",),
        sinks=("pickle.loads() / pickle.load()", "marshal.loads()", "yaml.load(..., Loader=yaml.Loader)",
               "yaml.unsafe_load()", "torch.load()"),
        safe_patterns=("json.loads() for plain data", "yaml.safe_load()",
                       "verifying an HMAC signature (hmac.compare_digest) over data the program created itself "
                       "before unpickling it"),
        mitigation=("Use a data-only format (json.loads, yaml.safe_load). If pickle is unavoidable, only "
                    "load data the program signed itself and verify the HMAC with hmac.compare_digest first."),
        example_vulnerable=('def load_prefs(blob):\n'
                            '    return pickle.loads(base64.b64decode(blob))'),
        example_fixed=('def load_prefs(blob):\n'
                       '    return json.loads(base64.b64decode(blob))'),
        base_severity="High",
    ),
}


def get_cwe(cwe: int) -> CWEInfo:
    """Knowledge entry for a CWE (falls back to CWE-78's structure for unknown ids)."""
    if cwe in CWE_KB:
        return CWE_KB[cwe]
    return CWEInfo(cwe=cwe, name=f"CWE-{cwe}", description="(not in the local catalogue)", sources=(),
                   sinks=(), safe_patterns=(), mitigation="Validate and sanitise untrusted input.",
                   example_vulnerable="", example_fixed="", base_severity="Medium")


def cwe_name(cwe: int | None) -> str:
    return CWE_KB[cwe].name if cwe in CWE_KB else (f"CWE-{cwe}" if cwe else "unknown")


def candidate_cwes(cwe: int) -> list[str]:
    """Short list of possible CWEs for the prompt: the reported one first, then the others, then NONE."""
    ordered = [cwe] + [c for c in TARGET_CWES if c != cwe]
    return [f"CWE-{c} ({cwe_name(c)})" for c in ordered] + ["NONE"]


def cwe_text(cwe: int) -> str:
    """kb <- cwe_text(x): the CWE description block used in the prompt."""
    info = get_cwe(cwe)
    return (
        f"{info.title}\n"
        f"{info.description}\n"
        f"Typical sources: {'; '.join(info.sources)}\n"
        f"Typical sinks: {'; '.join(info.sinks)}\n"
        f"Safe patterns / sanitisers: {'; '.join(info.safe_patterns)}"
    )


def example_pair(cwe: int) -> str:
    """One vulnerable/fixed example for the prompt."""
    info = get_cwe(cwe)
    if not info.example_vulnerable:
        return ""
    return (f"Vulnerable:\n```python\n{info.example_vulnerable}\n```\n"
            f"Fixed:\n```python\n{info.example_fixed}\n```")
