"""Pure-Python stdlib-only YARA/YARA-X & Sigma threat detection engine.

Provides offline:
  - YARA / YARA-X structural validation and performance linting (`validate_yara`)
  - Sigma rule validation (`validate_sigma`)
  - Deterministic Sigma-to-SIEM translation (`translate_sigma`) for Splunk SPL,
    Microsoft Sentinel/Defender KQL, Elastic/OpenSearch Lucene, and extended grep
  - Offline Sigma log event evaluation (`eval_sigma_events`)

Zero third-party dependencies. Uses `hermes_yaml.safe_load` when running inside
Hermes and falls back to a bounded pure-Python YAML subset parser for standalone
execution and testing.
"""

from __future__ import annotations

import bisect
import datetime
import ipaddress
import itertools
import json
import math
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_RULE_BYTES = 262_144  # 256 KiB safety bound
MAX_YAML_LINES = 4000
MAX_YAML_DEPTH = 24
MAX_YAML_NODES = 10_000
DEFAULT_MAX_EVENTS = 500
MAX_EVENTS_CAP = 5000

MAX_CONDITION_CHARS = 8192
MAX_CONDITION_TOKENS = 1024
MAX_CONDITION_DEPTH = 32
MAX_CONDITIONS = 32
MAX_SELECTIONS = 256

MAX_REGEX_LEN = 512
MAX_REGEX_DEPTH = 16
MAX_REGEX_REPEAT = 500
MAX_REGEX_UNBOUNDED_WILDCARDS = 3
MAX_WILDCARD_LEN = 512
MAX_EVENT_FIELD_CHARS = 16_384
MAX_EVENT_FLATTEN_STRINGS = 1024

DEFAULT_REGEX_MATCH_TIMEOUT_MS = 250
MIN_REGEX_MATCH_TIMEOUT_MS = 25
MAX_REGEX_MATCH_TIMEOUT_MS = 2000

DEFAULT_EVAL_BUDGET_MS = 2000
MIN_EVAL_BUDGET_MS = 50
MAX_EVAL_BUDGET_MS = 5000

MAX_REGEX_TIMEOUTS_PER_EVAL = 3

_WORKER_PATH = Path(__file__).resolve().with_name("_regex_worker.py")
_SAFE_WORKER_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
)

MAX_YARA_RULES = 200
MAX_YARA_STRINGS_PER_RULE = 500
MAX_YARA_HEX_TOKENS = 4096
MAX_YARA_HEX_GROUP_DEPTH = 32
MAX_YARA_HEX_JUMP = 1_000_000
MAX_YARA_COND_DEPTH = 64

SUPPORTED_TARGETS = ("splunk", "kql", "lucene", "grep")
TARGET_ALIASES: dict[str, str] = {
    "splunk": "splunk",
    "spl": "splunk",
    "kql": "kql",
    "sentinel": "kql",
    "defender": "kql",
    "lucene": "lucene",
    "elastic": "lucene",
    "opensearch": "lucene",
    "grep": "grep",
    "egrep": "grep",
}

# ---------------------------------------------------------------------------
# YARA / YARA-X Constants
# ---------------------------------------------------------------------------

_YARA_KEYWORDS = frozenset(
    {
        "all",
        "and",
        "any",
        "ascii",
        "at",
        "base64",
        "base64wide",
        "condition",
        "contains",
        "defined",
        "endswith",
        "entrypoint",
        "false",
        "filesize",
        "for",
        "fullword",
        "global",
        "icontains",
        "iendswith",
        "iequals",
        "import",
        "in",
        "include",
        "int16",
        "int16be",
        "int32",
        "int32be",
        "int8",
        "int8be",
        "istartswith",
        "matches",
        "meta",
        "nocase",
        "none",
        "not",
        "of",
        "or",
        "private",
        "rule",
        "startswith",
        "strings",
        "them",
        "true",
        "uint16",
        "uint16be",
        "uint32",
        "uint32be",
        "uint8",
        "uint8be",
        "wide",
        "xor",
    }
)

_YARA_STANDARD_MODULES = frozenset(
    {
        "pe",
        "elf",
        "macho",
        "hash",
        "math",
        "vt",
        "dotnet",
        "time",
        "console",
        "string",
        "cuckoo",
        "magic",
        "lnk",
        "crx",
        "dex",
    }
)
YARA_STANDARD_MODULES = _YARA_STANDARD_MODULES
YARA_KEYWORDS = _YARA_KEYWORDS

_YARA_TEXT_MODIFIERS = frozenset(
    {"nocase", "wide", "ascii", "fullword", "private", "xor", "base64", "base64wide"}
)
_YARA_REGEX_MODIFIERS = frozenset({"nocase", "wide", "ascii", "fullword", "private"})
_YARA_HEX_MODIFIERS = frozenset({"private"})
_YARA_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_HEX_BYTE_RE = re.compile(r"^[0-9A-Fa-f?]{2}$")
_HEX_JUMP_RE = re.compile(r"^\[(\d*)(?:-(\d*))?\]$")
_YARA_MOD_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:\s*\(([^)]*)\))?")
_YARA_STR_ID_RE = re.compile(r"\$([A-Za-z0-9_]*)")
_YARA_RX_FLAGS_RE = re.compile(r"([A-Za-z]+)")
_YARA_META_ENTRY_RE = re.compile(
    r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("(?:\\.|[^"\\])*"|-?(?:0x[0-9a-fA-F]+|\d+)|true|false)'
)
_YARA_COND_REF_RE = re.compile(r"([#$@!])([A-Za-z0-9_]*)(\*)?")
_YARA_IMPORT_RE = re.compile(r'(import|include)\s+"([^"]+)"')
_YARA_HEADER_RE = re.compile(
    r"((?:(?:private|global)\s+)*)rule\s+([A-Za-z_][A-Za-z0-9_]*)"
    r"(?:\s*:\s*([A-Za-z0-9_]+(?:\s+[A-Za-z0-9_]+)*))?\s*\{"
)
_YARA_SECTION_RE = re.compile(r"(?m)^\s*(meta|strings|condition)\s*:")
_YARA_HEX_TOKEN_RE = re.compile(r"\[[^\]]*\]|\(|\)|\||&|~|[^\s()\[\]|&~]+")

# ---------------------------------------------------------------------------
# Sigma Constants
# ---------------------------------------------------------------------------

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SIGMA_STATUSES = frozenset({"experimental", "test", "stable", "deprecated", "unsupported"})
_SIGMA_LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})
_SIGMA_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)+$")
_ATTACK_TECHNIQUE_RE = re.compile(r"^attack\.(?:t\d{4}(?:\.\d{3})?|[gsm]\d{4})$")
_ATTACK_TECHNIQUE_ID_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
_ATTACK_TACTICS = frozenset(
    {
        "attack.reconnaissance",
        "attack.resource-development",
        "attack.resource_development",
        "attack.initial-access",
        "attack.initial_access",
        "attack.execution",
        "attack.persistence",
        "attack.privilege-escalation",
        "attack.privilege_escalation",
        "attack.defense-evasion",
        "attack.defense_evasion",
        "attack.credential-access",
        "attack.credential_access",
        "attack.discovery",
        "attack.lateral-movement",
        "attack.lateral_movement",
        "attack.collection",
        "attack.command-and-control",
        "attack.command_and_control",
        "attack.exfiltration",
        "attack.impact",
    }
)
_SIGMA_MODIFIERS = frozenset(
    {
        "contains",
        "startswith",
        "endswith",
        "all",
        "re",
        "i",
        "m",
        "s",
        "cased",
        "exists",
        "cidr",
        "gt",
        "gte",
        "lt",
        "lte",
        "base64",
        "base64offset",
        "windash",
        "wide",
        "utf16",
        "utf16le",
        "utf16be",
        "expand",
    }
)
SIGMA_MODIFIERS = _SIGMA_MODIFIERS
_LOGSOURCE_STANDARD_KEYS = frozenset({"category", "product", "service", "definition"})

# ---------------------------------------------------------------------------
# Helpers & Normalization
# ---------------------------------------------------------------------------


def _normalize_plain(
    obj: Any, depth: int = 0, _budget: list[int] | None = None
) -> Any:
    """Convert YAML/ruamel objects (CommentedMap, date, etc.) to plain JSON-safe Python."""
    if _budget is None:
        _budget = [0]
    _budget[0] += 1
    if _budget[0] > MAX_YAML_NODES:
        raise ValueError(f"Structure exceeds maximum node count ({MAX_YAML_NODES}).")
    if depth > MAX_YAML_DEPTH:
        raise ValueError("Structure exceeds maximum nesting depth.")
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, (datetime.datetime, datetime.date)):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _normalize_plain(v, depth + 1, _budget) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_normalize_plain(item, depth + 1, _budget) for item in obj]
    return str(obj)


# ---------------------------------------------------------------------------
# Stdlib-Only Static ReDoS Analyzer & Linear-Time Wildcard Matcher
# ---------------------------------------------------------------------------


def _match_sigma_wildcard(text: str, pattern: str, *, cased: bool = False) -> bool:
    """Iterative O(|text| * |pattern|) Sigma wildcard matcher (`*`, `?`, `\\*`, `\\?`).

    Guaranteed free of exponential regex backtracking regardless of wildcard density.
    """
    if len(pattern) > MAX_WILDCARD_LEN:
        return False
    if not cased:
        text = text.lower()
        pattern = pattern.lower()

    # Tokenize pattern into ('*', None), ('?', None), or ('lit', ch)
    tokens: list[tuple[str, str]] = []
    i = 0
    n_pat = len(pattern)
    while i < n_pat:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n_pat and pattern[i + 1] in ("*", "?"):
            tokens.append(("lit", pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            if not tokens or tokens[-1][0] != "*":
                tokens.append(("*", ""))
        elif ch == "?":
            tokens.append(("?", ""))
        else:
            tokens.append(("lit", ch))
        i += 1

    ti = 0
    pi = 0
    n_txt = len(text)
    n_tok = len(tokens)
    star_pi = -1
    star_ti = -1

    while ti < n_txt:
        if pi < n_tok and tokens[pi][0] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif pi < n_tok and (tokens[pi][0] == "?" or tokens[pi][1] == text[ti]):
            ti += 1
            pi += 1
        elif star_pi != -1:
            star_ti += 1
            ti = star_ti
            pi = star_pi + 1
        else:
            return False

    while pi < n_tok and tokens[pi][0] == "*":
        pi += 1
    return pi == n_tok


def _atoms_may_overlap(a: tuple[str, str], b: tuple[str, str]) -> bool:
    """Conservative check whether two regex atoms can match a common character."""
    ka, va = a
    kb, vb = b
    if ka == "anchor" or kb == "anchor":
        return False
    if ka == "lit" and kb == "lit":
        return va.lower() == vb.lower()
    pair = {(ka, va), (kb, vb)}
    if pair in (
        {("esc", "s"), ("esc", "S")},
        {("esc", "d"), ("esc", "D")},
        {("esc", "w"), ("esc", "W")},
    ):
        return False
    if ka == "lit" and kb == "esc":
        if vb == "s":
            return va.isspace()
        if vb == "S":
            return not va.isspace()
        if vb == "d":
            return va.isdigit()
        if vb == "D":
            return not va.isdigit()
        if vb == "w":
            return va.isalnum() or va == "_"
        if vb == "W":
            return not (va.isalnum() or va == "_")
    if kb == "lit" and ka == "esc":
        return _atoms_may_overlap(b, a)
    return True


def _branch_start_atom(items: list[tuple[tuple[str, str], bool]]) -> tuple[str, str] | None:
    for atom, _ in items:
        if atom[0] != "anchor":
            return atom
    return None


def _check_regex_safety(pattern: str) -> str | None:
    """Static stdlib-only ReDoS and complexity safety check for untrusted regexes.

    Returns a short reason string if the regex is rejected as unsafe, or None if safe.
    """
    if not isinstance(pattern, str):
        return "Regex pattern must be a string."
    if len(pattern) > MAX_REGEX_LEN:
        return f"Regex exceeds maximum length ({MAX_REGEX_LEN} characters)."
    if "\x00" in pattern:
        return "Regex contains raw NUL byte."

    n = len(pattern)
    pos = 0
    unbounded_wildcards = 0

    def parse_quantifier() -> tuple[bool, bool, bool, bool]:
        """Parse optional quantifier at `pos`.

        Returns `(has_quant, is_repeating, is_unbounded, allows_zero)`.
        Raises ValueError on unsafe huge repeat bounds.
        """
        nonlocal pos
        if pos >= n:
            return False, False, False, False
        ch = pattern[pos]
        if ch == "*":
            pos += 1
            if pos < n and pattern[pos] in ("?", "+"):
                pos += 1
            return True, True, True, True
        if ch == "+":
            pos += 1
            if pos < n and pattern[pos] in ("?", "+"):
                pos += 1
            return True, True, True, False
        if ch == "?":
            pos += 1
            if pos < n and pattern[pos] in ("?", "+"):
                pos += 1
            return True, False, False, True
        if ch == "{":
            close = pattern.find("}", pos + 1)
            if close != -1:
                body = pattern[pos + 1 : close]
                m = re.fullmatch(r"(\d+)(?:,(\d*))?", body)
                if m:
                    lo_s, hi_s = m.group(1), m.group(2)
                    if len(lo_s) > 4 or (hi_s is not None and len(hi_s) > 4):
                        raise ValueError("Regex repeat quantifier bound is too large.")
                    lo = int(lo_s)
                    hi = None if (hi_s == "") else (int(hi_s) if hi_s is not None else lo)
                    if lo > MAX_REGEX_REPEAT or (hi is not None and hi > MAX_REGEX_REPEAT):
                        raise ValueError(
                            f"Regex repeat quantifier exceeds maximum ({MAX_REGEX_REPEAT})."
                        )
                    pos = close + 1
                    if pos < n and pattern[pos] in ("?", "+"):
                        pos += 1
                    is_rep = hi is None or hi > 1
                    is_unb = hi is None
                    return True, is_rep, is_unb, (lo == 0)
        return False, False, False, False

    def parse_char_class() -> tuple[str, str]:
        nonlocal pos
        start = pos
        pos += 1  # consume '['
        negated = False
        if pos < n and pattern[pos] == "^":
            negated = True
            pos += 1
        if pos < n and pattern[pos] == "]":
            pos += 1
        while pos < n:
            ch = pattern[pos]
            if ch == "\\" and pos + 1 < n:
                pos += 2
                continue
            if ch == "]":
                pos += 1
                inner = pattern[start + 1 : pos - 1]
                if negated and inner == "^\\s":
                    return ("esc", "S")
                if negated and inner == "^\\d":
                    return ("esc", "D")
                if negated and inner == "^\\w":
                    return ("esc", "W")
                return ("class", inner)
            pos += 1
        return ("class", pattern[start:])

    def parse_expr(depth: int) -> tuple[bool, bool, bool, list[list[tuple[tuple[str, str], bool]]]]:
        """Parse an alternation sequence up to `)` or end.

        Returns `(has_inner_repeating, has_inner_quant, has_nullable_branch, branches)`.
        """
        nonlocal pos, unbounded_wildcards
        if depth > MAX_REGEX_DEPTH:
            raise ValueError(f"Regex group nesting exceeds maximum depth ({MAX_REGEX_DEPTH}).")

        branches: list[list[tuple[tuple[str, str], bool]]] = []
        cur_branch: list[tuple[tuple[str, str], bool]] = []
        cur_branch_nullable = True
        any_repeating = False
        any_quant = False
        any_nullable_branch = False

        while pos < n:
            ch = pattern[pos]
            if ch == ")":
                break
            if ch == "|":
                if not cur_branch or cur_branch_nullable:
                    any_nullable_branch = True
                branches.append(cur_branch)
                cur_branch = []
                cur_branch_nullable = True
                pos += 1
                continue

            atom: tuple[str, str]
            sub_has_rep = False
            sub_has_quant = False
            sub_nullable = False
            sub_is_lookaround = False
            sub_branches: list[list[tuple[tuple[str, str], bool]]] = []

            if ch == "\\":
                if pos + 1 < n:
                    nxt = pattern[pos + 1]
                    if nxt in "123456789":
                        raise ValueError("Regex backreferences are not permitted (ReDoS risk).")
                    if nxt in ("s", "S", "d", "D", "w", "W"):
                        atom = ("esc", nxt)
                    elif nxt in ("b", "B", "A", "Z"):
                        atom = ("anchor", nxt)
                    elif nxt == "x" and pos + 3 < n:
                        atom = ("lit", pattern[pos : pos + 4])
                        pos += 2
                    elif nxt == "u" and pos + 5 < n:
                        atom = ("lit", pattern[pos : pos + 6])
                        pos += 4
                    else:
                        atom = ("lit", nxt)
                    pos += 2
                else:
                    atom = ("lit", "\\")
                    pos += 1
            elif ch == "[":
                atom = parse_char_class()
            elif ch == ".":
                atom = ("dot", ".")
                pos += 1
            elif ch in ("^", "$"):
                atom = ("anchor", ch)
                pos += 1
            elif ch == "(":
                pos += 1
                if pos < n and pattern[pos] == "?":
                    if pattern.startswith("?P=", pos):
                        raise ValueError("Regex named backreferences are not permitted (ReDoS risk).")
                    if pattern.startswith("?(", pos):
                        raise ValueError(
                            "Regex conditional backreferences are not permitted (ReDoS risk)."
                        )
                    if pattern.startswith(("?=", "?!", "?<=", "?<!"), pos):
                        sub_is_lookaround = True
                        pos += 3 if pattern[pos + 1] == "<" else 2
                    elif pattern.startswith("?:", pos):
                        pos += 2
                    elif pattern.startswith("?P<", pos):
                        end_name = pattern.find(">", pos + 3)
                        pos = (end_name + 1) if end_name != -1 else (pos + 3)
                    elif pattern.startswith("?#", pos):
                        end_cmt = pattern.find(")", pos + 2)
                        pos = (end_cmt + 1) if end_cmt != -1 else n
                        continue
                    else:
                        # Inline flags `(?i)` or `(?i:...)`
                        m_flg = re.match(r"\?[aiLmsux-]+(?::|\))", pattern[pos:])
                        if m_flg:
                            if m_flg.group(0).endswith(")"):
                                pos += m_flg.end()
                                continue
                            pos += m_flg.end()
                        else:
                            pos += 1
                sub_has_rep, sub_has_quant, sub_nullable, sub_branches = parse_expr(depth + 1)
                if pos < n and pattern[pos] == ")":
                    pos += 1
                if sub_is_lookaround and sub_has_rep:
                    raise ValueError("Quantified expressions inside regex lookarounds are not permitted (ReDoS risk).")
                atom = ("group", "")
            else:
                atom = ("lit", ch)
                pos += 1

            has_q, is_rep, is_unb, allows_zero = parse_quantifier()
            if has_q:
                any_quant = True
            if is_rep:
                any_repeating = True
            if is_unb and atom[0] == "dot":
                unbounded_wildcards += 1
                if unbounded_wildcards > MAX_REGEX_UNBOUNDED_WILDCARDS:
                    raise ValueError(
                        f"Regex contains too many unbounded wildcards (>{MAX_REGEX_UNBOUNDED_WILDCARDS}; ReDoS risk)."
                    )

            atom_nullable = (
                allows_zero
                or atom[0] == "anchor"
                or (atom[0] == "group" and sub_nullable)
            )
            if not atom_nullable:
                cur_branch_nullable = False

            if atom[0] == "group":
                if is_rep:
                    if sub_is_lookaround:
                        raise ValueError("Quantified lookaround is not permitted (ReDoS risk).")
                    if sub_has_rep:
                        raise ValueError("Nested repeating quantifiers are not permitted (ReDoS risk).")
                    if sub_nullable:
                        raise ValueError("Quantified group with nullable branch is not permitted (ReDoS risk).")
                    if len(sub_branches) > 1:
                        # Reject quantified alternation unless every branch begins with a mutually disjoint literal.
                        starts: list[tuple[str, str]] = []
                        for br in sub_branches:
                            st = _branch_start_atom(br)
                            if st is None or st[0] != "lit":
                                raise ValueError(
                                    "Quantified overlapping alternation is not permitted (ReDoS risk)."
                                )
                            for prev in starts:
                                if _atoms_may_overlap(prev, st):
                                    raise ValueError(
                                        "Quantified overlapping alternation is not permitted (ReDoS risk)."
                                    )
                            starts.append(st)
                    elif sub_has_quant and len(sub_branches) == 1:
                        # A single branch containing optional `?` under `+`/`*` like `(a?b?)+` or `(\w\s?)+`
                        raise ValueError(
                            "Quantified group containing optional/quantified sub-expression is not permitted (ReDoS risk)."
                        )
                if sub_has_rep:
                    any_repeating = True
                if sub_has_quant:
                    any_quant = True

            # Check adjacent unbounded overlapping atoms (polynomial ReDoS e.g. `.*.*`, `a+a+`, `\w+\w+`)
            if is_unb and cur_branch:
                prev_atom, prev_unb = cur_branch[-1]
                if prev_unb and _atoms_may_overlap(prev_atom, atom):
                    raise ValueError("Adjacent overlapping unbounded quantifiers are not permitted (ReDoS risk).")

            cur_branch.append((atom, is_unb))

        if not cur_branch or cur_branch_nullable:
            any_nullable_branch = True
        branches.append(cur_branch)
        return any_repeating, any_quant, any_nullable_branch, branches

    try:
        parse_expr(0)
    except ValueError as exc:
        return str(exc)
    return None


# ---------------------------------------------------------------------------
# Pure-Python Bounded YAML Subset Parser (Sigma fallback)
# ---------------------------------------------------------------------------


class YamlParseError(ValueError):
    """Raised when the bounded YAML subset parser encounters invalid syntax."""


def _strip_yaml_comment(line: str) -> str:
    """Strip inline `# comment` outside single or double quotes."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_key_value(text: str) -> tuple[str, str] | None:
    """Split a YAML mapping line `key: value` outside quotes/flow brackets."""
    in_single = False
    in_double = False
    bracket_depth = 0
    brace_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif ch == ":" and bracket_depth == 0 and brace_depth == 0:
                if i + 1 == n or text[i + 1] in (" ", "\t"):
                    key_raw = text[:i].strip()
                    val_raw = text[i + 1 :].strip()
                    if key_raw:
                        return key_raw, val_raw
                    return None
        i += 1
    return None


def _split_flow_items(inner: str) -> list[str]:
    """Split comma-separated flow sequence/mapping entries respecting quotes and nesting."""
    items: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    depth = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if in_single:
            cur.append(ch)
            if ch == "'":
                if i + 1 < n and inner[i + 1] == "'":
                    cur.append(inner[i + 1])
                    i += 2
                    continue
                in_single = False
        elif in_double:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
                cur.append(ch)
            elif ch == '"':
                in_double = True
                cur.append(ch)
            elif ch in ("[", "{"):
                depth += 1
                cur.append(ch)
            elif ch in ("]", "}"):
                depth -= 1
                if depth < 0:
                    raise YamlParseError("Unbalanced closing bracket in flow collection.")
                cur.append(ch)
            elif ch == "," and depth == 0:
                items.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        i += 1
    if in_single or in_double or depth != 0:
        raise YamlParseError("Unterminated quote or bracket in flow collection.")
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def _unescape_double_quoted(raw: str) -> str:
    """Decode YAML double-quoted string escapes."""
    out: list[str] = []
    i = 0
    n = len(raw)
    escapes = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "\\": "\\",
        '"': '"',
        "/": "/",
        "0": "\0",
        "b": "\b",
        "f": "\f",
    }
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < n:
                hex_part = raw[i + 2 : i + 4]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    i += 4
                    continue
            if nxt == "u" and i + 5 < n:
                hex_part = raw[i + 2 : i + 6]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    i += 6
                    continue
            out.append("\\" + nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_single_quoted(s: str) -> str:
    """Parse a complete YAML single-quoted scalar, rejecting trailing garbage."""
    out: list[str] = []
    i = 1
    n = len(s)
    while i < n:
        if s[i] == "'":
            if i + 1 < n and s[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            if i == n - 1:
                return "".join(out)
            raise YamlParseError(f"Unexpected trailing content after single-quoted string: {s[:40]!r}")
        out.append(s[i])
        i += 1
    raise YamlParseError(f"Unterminated single-quoted string: {s[:40]!r}")


def _parse_double_quoted(s: str) -> str:
    """Parse a complete YAML double-quoted scalar, rejecting trailing garbage."""
    i = 1
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            if i == n - 1:
                return _unescape_double_quoted(s[1:-1])
            raise YamlParseError(f"Unexpected trailing content after double-quoted string: {s[:40]!r}")
        i += 1
    raise YamlParseError(f"Unterminated double-quoted string: {s[:40]!r}")


def _parse_yaml_scalar(
    raw: str, depth: int = 0, _budget: list[int] | None = None
) -> Any:
    """Parse a YAML scalar or inline flow collection."""
    if _budget is not None:
        _budget[0] += 1
        if _budget[0] > MAX_YAML_NODES:
            raise YamlParseError(f"YAML exceeds maximum node count ({MAX_YAML_NODES}).")
    if depth > MAX_YAML_DEPTH:
        raise YamlParseError("YAML nesting exceeds maximum depth.")
    s = raw.strip()
    if not s:
        return None
    if s.startswith("'"):
        return _parse_single_quoted(s)
    if s.startswith('"'):
        return _parse_double_quoted(s)
    if s.startswith(("&", "*")):
        raise YamlParseError("YAML anchors and aliases are not permitted in Sigma rules.")
    if s.startswith("!"):
        raise YamlParseError("Explicit YAML tags are not permitted in Sigma rules.")
    if s.startswith(("]", "}")):
        raise YamlParseError(f"Unexpected closing bracket in YAML scalar: {s[:20]!r}")
    if s.startswith("["):
        if not s.endswith("]"):
            raise YamlParseError("Unterminated flow sequence '['.")
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [
            _parse_yaml_scalar(item, depth + 1, _budget) for item in _split_flow_items(inner)
        ]
    if s.startswith("{"):
        if not s.endswith("}"):
            raise YamlParseError("Unterminated flow mapping '{'.")
        inner = s[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _split_flow_items(inner):
            kv = _split_key_value(item)
            if kv is None:
                raise YamlParseError(f"Invalid flow mapping entry: {item!r}")
            k = str(_parse_yaml_scalar(kv[0], depth + 1, _budget))
            if k == "<<":
                raise YamlParseError("YAML merge keys ('<<') are not permitted in Sigma rules.")
            result[k] = _parse_yaml_scalar(kv[1], depth + 1, _budget)
        return result
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if len(s) <= 300 and re.fullmatch(r"-?(?:0|[1-9][0-9]*)", s):
        return int(s)
    if len(s) <= 300 and re.fullmatch(r"-?(?:0|[1-9][0-9]*)\.[0-9]+", s):
        return float(s)
    return s


_YAML_ANCHOR_ALIAS_TOKEN_RE = re.compile(r"^[&*][^\s,\[\]{}]+")
_YAML_TAG_TOKEN_RE = re.compile(r"^!(?:![A-Za-z0-9_./:-]+|<[^>]+>|[A-Za-z0-9_./:-]+)")


def _check_yaml_safety(text: str) -> str | None:
    """Reject YAML NUL bytes, line-count overflow, anchors/aliases, merge keys, and explicit tags.

    Runs prior to both `hermes_yaml.safe_load` and `_parse_yaml_subset` to block YAML
    alias expansion ("Billion Laughs") and unsafe tag constructs.
    """
    if "\x00" in text:
        return "Sigma YAML contains raw NUL byte."
    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(raw_lines) > MAX_YAML_LINES:
        return f"YAML exceeds maximum line count ({MAX_YAML_LINES})."

    block_scalar_indent: int | None = None

    for idx, raw_line in enumerate(raw_lines, start=1):
        if block_scalar_indent is not None:
            if raw_line.strip() == "":
                continue
            lead = len(raw_line) - len(raw_line.lstrip(" "))
            if lead > block_scalar_indent:
                continue
            block_scalar_indent = None

        cleaned = _strip_yaml_comment(raw_line)
        stripped = cleaned.lstrip(" ")
        if not stripped:
            continue
        indent = len(cleaned) - len(stripped)

        # Scan candidate value tokens (top-level, after `: `, `- `, `[`, `{`, `,`) outside quotes
        # for YAML anchors (&name), aliases (*name), merge keys (<<:), or explicit tags (!!tag).
        if stripped.startswith("<<:") or stripped == "<<":
            return f"Line {idx}: YAML merge keys ('<<') are not permitted in Sigma rules."

        # Check block scalar opener so literal content inside `|` / `>` isn't false-positived.
        check_part = stripped
        if check_part.startswith("- "):
            check_part = check_part[2:].strip()
        kv = _split_key_value(check_part)
        if kv is not None:
            k_raw, v_raw = kv
            k_clean = k_raw.strip()
            if k_clean == "<<":
                return f"Line {idx}: YAML merge keys ('<<') are not permitted in Sigma rules."
            if _YAML_ANCHOR_ALIAS_TOKEN_RE.match(k_clean):
                return f"Line {idx}: YAML anchors and aliases are not permitted in Sigma rules."
            if _YAML_TAG_TOKEN_RE.match(k_clean):
                return f"Line {idx}: Explicit YAML tags are not permitted in Sigma rules."
            if v_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                block_scalar_indent = indent
                continue
            if _YAML_ANCHOR_ALIAS_TOKEN_RE.match(v_raw):
                return f"Line {idx}: YAML anchors and aliases are not permitted in Sigma rules."
            if _YAML_TAG_TOKEN_RE.match(v_raw):
                return f"Line {idx}: Explicit YAML tags are not permitted in Sigma rules."
            # Also scan inside flow collections `[ ... ]` or `{ ... }` for anchors/aliases/tags
            if v_raw.startswith(("[", "{")):
                err = _scan_flow_for_yaml_anchors(v_raw, idx)
                if err:
                    return err
        else:
            if check_part in ("|", "|-", "|+", ">", ">-", ">+"):
                block_scalar_indent = indent
                continue
            if _YAML_ANCHOR_ALIAS_TOKEN_RE.match(check_part):
                return f"Line {idx}: YAML anchors and aliases are not permitted in Sigma rules."
            if _YAML_TAG_TOKEN_RE.match(check_part):
                return f"Line {idx}: Explicit YAML tags are not permitted in Sigma rules."
            if check_part.startswith(("[", "{")):
                err = _scan_flow_for_yaml_anchors(check_part, idx)
                if err:
                    return err
    return None


def _scan_flow_for_yaml_anchors(flow_text: str, lineno: int) -> str | None:
    """Detect unquoted `&anchor`, `*alias`, `<<:`, or `!!tag` inside inline flow collections."""
    in_single = False
    in_double = False
    expect_node = True
    i = 0
    n = len(flow_text)
    while i < n:
        ch = flow_text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and flow_text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            expect_node = False
            i += 1
            continue
        if ch == '"':
            in_double = True
            expect_node = False
            i += 1
            continue
        if ch in ("[", "{", ",", ":"):
            expect_node = True
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue
        if expect_node:
            rest = flow_text[i:]
            if _YAML_ANCHOR_ALIAS_TOKEN_RE.match(rest):
                return f"Line {lineno}: YAML anchors and aliases are not permitted in Sigma rules."
            if _YAML_TAG_TOKEN_RE.match(rest):
                return f"Line {lineno}: Explicit YAML tags are not permitted in Sigma rules."
            if rest.startswith("<<:"):
                return f"Line {lineno}: YAML merge keys ('<<') are not permitted in Sigma rules."
            expect_node = False
        i += 1
    return None


def _parse_yaml_subset(text: str) -> Any:
    """Bounded pure-Python YAML subset parser designed for Sigma rules."""
    safety_err = _check_yaml_safety(text)
    if safety_err is not None:
        raise YamlParseError(safety_err)

    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(raw_lines) > MAX_YAML_LINES:
        raise YamlParseError(f"YAML exceeds maximum line count ({MAX_YAML_LINES}).")

    # Tokenize non-empty, non-comment lines with original indentation & raw text for block scalars.
    # Each entry: (lineno, indent, stripped_no_comment, raw_line)
    entries: list[tuple[int, int, str, str]] = []
    seen_content = False
    doc_ended = False
    for idx, raw_line in enumerate(raw_lines, start=1):
        cleaned = _strip_yaml_comment(raw_line)
        stripped = cleaned.lstrip(" ")
        if not stripped:
            continue
        if stripped.startswith("\t"):
            raise YamlParseError(f"Line {idx}: tabs are not allowed for YAML indentation.")
        indent = len(cleaned) - len(stripped)
        if indent == 0 and stripped == "---":
            if seen_content or doc_ended:
                raise YamlParseError(f"Line {idx}: multi-document YAML streams are not supported.")
            continue
        if indent == 0 and stripped == "...":
            doc_ended = True
            continue
        if doc_ended:
            raise YamlParseError(f"Line {idx}: unexpected content after YAML document end marker '...'.")
        seen_content = True
        entries.append((idx, indent, stripped, raw_line))

    if not entries:
        return None

    budget = [0]

    def bump_nodes() -> None:
        budget[0] += 1
        if budget[0] > MAX_YAML_NODES:
            raise YamlParseError(f"YAML exceeds maximum node count ({MAX_YAML_NODES}).")

    def read_block_scalar(start_idx: int, parent_indent: int, style: str) -> tuple[str, int]:
        """Collect indented lines for a YAML `|` or `>` block scalar."""
        header_lineno = entries[start_idx - 1][0]
        raw_idx = header_lineno  # 0-based index of the next raw line
        collected: list[str] = []
        block_indent: int | None = None
        while raw_idx < len(raw_lines):
            rline = raw_lines[raw_idx]
            if rline.strip() == "":
                collected.append("")
                raw_idx += 1
                continue
            lead = len(rline) - len(rline.lstrip(" "))
            if lead <= parent_indent:
                break
            if block_indent is None:
                block_indent = lead
            collected.append(rline[min(lead, block_indent) :])
            raw_idx += 1

        new_pos = start_idx
        while new_pos < len(entries) and entries[new_pos][0] <= raw_idx:
            new_pos += 1

        chomp = style[1:] if len(style) > 1 else ""
        folded = style.startswith(">")
        while collected and collected[-1] == "" and chomp != "+":
            collected.pop()
        if folded:
            paragraphs: list[str] = []
            buf: list[str] = []
            for ln in collected:
                if ln == "":
                    if buf:
                        paragraphs.append(" ".join(buf))
                        buf = []
                    paragraphs.append("")
                else:
                    buf.append(ln)
            if buf:
                paragraphs.append(" ".join(buf))
            result_str = "\n".join(paragraphs)
        else:
            result_str = "\n".join(collected)
        if chomp != "-" and result_str:
            result_str += "\n"
        return result_str, new_pos

    def parse_node(pos: int, min_indent: int, depth: int) -> tuple[Any, int]:
        bump_nodes()
        if depth > MAX_YAML_DEPTH:
            raise YamlParseError("YAML nesting exceeds maximum depth.")
        if pos >= len(entries):
            return None, pos
        _, indent, content, _ = entries[pos]
        if indent < min_indent:
            return None, pos
        if content == "-" or content.startswith("- "):
            return parse_sequence(pos, indent, depth + 1)
        if _split_key_value(content) is not None:
            return parse_mapping(pos, indent, depth + 1)
        return _parse_yaml_scalar(content, depth + 1, budget), pos + 1

    def parse_sequence(pos: int, seq_indent: int, depth: int) -> tuple[list[Any], int]:
        if depth > MAX_YAML_DEPTH:
            raise YamlParseError("YAML nesting exceeds maximum depth.")
        items: list[Any] = []
        while pos < len(entries):
            bump_nodes()
            lineno, indent, content, _ = entries[pos]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise YamlParseError(f"Line {lineno}: unexpected indentation inside sequence.")
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[2:].strip() if content.startswith("- ") else ""
            pos += 1
            if not rest:
                if pos < len(entries) and entries[pos][1] > seq_indent:
                    val, pos = parse_node(pos, seq_indent + 1, depth + 1)
                    items.append(val)
                else:
                    items.append(None)
                continue
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                val, pos = read_block_scalar(pos, seq_indent, rest)
                items.append(val)
                continue
            if rest == "-" or rest.startswith("- "):
                inline_val = _parse_yaml_scalar(rest[2:].strip(), depth + 1, budget)
                items.append([inline_val])
                continue
            kv = _split_key_value(rest)
            if kv is not None:
                item_indent = seq_indent + 2
                k_str = str(_parse_yaml_scalar(kv[0], depth + 1, budget))
                v_raw = kv[1]
                obj: dict[str, Any] = {}
                if not v_raw:
                    if pos < len(entries) and (
                        entries[pos][1] > item_indent
                        or (
                            entries[pos][1] == item_indent
                            and (entries[pos][2] == "-" or entries[pos][2].startswith("- "))
                        )
                    ):
                        obj[k_str], pos = parse_node(pos, item_indent, depth + 1)
                    else:
                        obj[k_str] = None
                elif v_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                    obj[k_str], pos = read_block_scalar(pos, item_indent, v_raw)
                else:
                    obj[k_str] = _parse_yaml_scalar(v_raw, depth + 1, budget)
                if pos < len(entries) and entries[pos][1] >= item_indent:
                    extra_indent = entries[pos][1]
                    more, pos = parse_mapping(pos, extra_indent, depth + 1)
                    obj.update(more)
                items.append(obj)
            else:
                items.append(_parse_yaml_scalar(rest, depth + 1, budget))
        return items, pos

    def parse_mapping(pos: int, map_indent: int, depth: int) -> tuple[dict[str, Any], int]:
        if depth > MAX_YAML_DEPTH:
            raise YamlParseError("YAML nesting exceeds maximum depth.")
        mapping: dict[str, Any] = {}
        while pos < len(entries):
            bump_nodes()
            lineno, indent, content, _ = entries[pos]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise YamlParseError(f"Line {lineno}: unexpected indentation inside mapping.")
            if content == "-" or content.startswith("- "):
                break
            kv = _split_key_value(content)
            if kv is None:
                raise YamlParseError(f"Line {lineno}: expected 'key: value' mapping entry.")
            key_raw, val_raw = kv
            key = str(_parse_yaml_scalar(key_raw, depth + 1, budget))
            pos += 1
            if not val_raw:
                if pos < len(entries):
                    next_indent = entries[pos][1]
                    next_content = entries[pos][2]
                    if next_indent > map_indent:
                        val, pos = parse_node(pos, next_indent, depth + 1)
                        mapping[key] = val
                        continue
                    if next_indent == map_indent and (
                        next_content == "-" or next_content.startswith("- ")
                    ):
                        val, pos = parse_sequence(pos, next_indent, depth + 1)
                        mapping[key] = val
                        continue
                mapping[key] = None
            elif val_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                val, pos = read_block_scalar(pos, map_indent, val_raw)
                mapping[key] = val
            else:
                mapping[key] = _parse_yaml_scalar(val_raw, depth + 1, budget)
        return mapping, pos

    doc, end_pos = parse_node(0, 0, 0)
    if end_pos < len(entries):
        lineno = entries[end_pos][0]
        raise YamlParseError(f"Line {lineno}: trailing unparsed YAML content.")
    return doc


def parse_sigma_input(rule_input: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Parse a Sigma rule from a dict, JSON string, or YAML string."""
    if isinstance(rule_input, dict):
        try:
            return _normalize_plain(rule_input), None
        except (ValueError, RecursionError) as exc:
            return None, str(exc)

    if not isinstance(rule_input, str):
        return None, "Sigma rule must be a YAML/JSON string or JSON object."

    if "\x00" in rule_input:
        return None, "Sigma rule input contains raw NUL byte."

    if len(rule_input.encode("utf-8")) > MAX_RULE_BYTES:
        return None, f"Sigma rule exceeds maximum size ({MAX_RULE_BYTES} bytes)."

    stripped = rule_input.strip()
    if not stripped:
        return None, "Sigma rule input is empty."

    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return None, f"Invalid JSON in Sigma rule: {exc.msg} (line {exc.lineno})."
        except RecursionError:
            return None, "Sigma JSON rule exceeds maximum nesting depth."
        if not isinstance(parsed, dict):
            return None, "Sigma rule top-level JSON must be an object."
        try:
            return _normalize_plain(parsed), None
        except (ValueError, RecursionError) as exc:
            return None, str(exc)

    safety_err = _check_yaml_safety(rule_input)
    if safety_err is not None:
        return None, f"Failed to parse Sigma YAML: {safety_err}"

    try:
        from hermes_yaml import safe_load as _hermes_yaml_safe_load
    except ImportError:
        _hermes_yaml_safe_load = None

    if _hermes_yaml_safe_load is not None:
        try:
            parsed = _hermes_yaml_safe_load(rule_input)
        except Exception as exc:
            return None, f"Failed to parse Sigma YAML: {exc}"
    else:
        try:
            parsed = _parse_yaml_subset(rule_input)
        except YamlParseError as exc:
            return None, f"Failed to parse Sigma YAML: {exc}"

    if not isinstance(parsed, dict):
        return None, "Sigma rule document must be a YAML mapping at top level."

    try:
        return _normalize_plain(parsed), None
    except (ValueError, RecursionError) as exc:
        return None, str(exc)


# ===========================================================================
# 1. YARA / YARA-X VALIDATOR
# ===========================================================================


class _LineIndex:
    """O(log N) offset-to-1-based-line-number mapper for large rule files."""

    def __init__(self, text: str) -> None:
        self._nl_positions = [idx for idx, ch in enumerate(text) if ch == "\n"]

    def line_at(self, pos: int) -> int:
        return bisect.bisect_left(self._nl_positions, pos) + 1


def _line_at(text: str, pos: int, line_index: _LineIndex | None = None) -> int:
    if line_index is not None:
        return line_index.line_at(pos)
    return text.count("\n", 0, pos) + 1


def _strip_yara_comments(source: str) -> tuple[str, list[dict[str, Any]]]:
    """Strip `//` and `/* ... */` comments outside strings/regexes, preserving line numbers."""
    out: list[str] = []
    errors: list[dict[str, Any]] = []
    i = 0
    n = len(source)
    in_string = False
    in_regex = False
    last_non_ws = ""
    word_buf: list[str] = []
    last_word = ""

    while i < n:
        ch = source[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            elif ch == "\n":
                errors.append(
                    {
                        "code": "UNTERMINATED_STRING",
                        "message": "Unterminated double-quoted string literal.",
                        "line": _line_at(source, i),
                        "rule": None,
                    }
                )
                in_string = False
            i += 1
            continue

        if in_regex:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == "/":
                in_regex = False
            elif ch == "\n":
                errors.append(
                    {
                        "code": "UNTERMINATED_REGEX",
                        "message": "Unterminated regular expression literal.",
                        "line": _line_at(source, i),
                        "rule": None,
                    }
                )
                in_regex = False
            i += 1
            continue

        # Not inside string or regex: check for comments first.
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            start_line = _line_at(source, i)
            out.append("  ")
            i += 2
            closed = False
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    closed = True
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if not closed:
                errors.append(
                    {
                        "code": "UNTERMINATED_COMMENT",
                        "message": "Unterminated block comment '/* ... */'.",
                        "line": start_line,
                        "rule": None,
                    }
                )
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            last_non_ws = ch
            word_buf.clear()
            i += 1
            continue

        if ch == "/" and (last_non_ws == "=" or last_word == "matches"):
            in_regex = True
            out.append(ch)
            last_non_ws = ch
            word_buf.clear()
            i += 1
            continue

        out.append(ch)
        if ch.isalnum() or ch == "_":
            word_buf.append(ch)
        else:
            if word_buf:
                last_word = "".join(word_buf)
                word_buf.clear()
        if not ch.isspace():
            last_non_ws = ch
        i += 1

    if in_string:
        errors.append(
            {
                "code": "UNTERMINATED_STRING",
                "message": "Unterminated double-quoted string literal at end of input.",
                "line": _line_at(source, n),
                "rule": None,
            }
        )
    if in_regex:
        errors.append(
            {
                "code": "UNTERMINATED_REGEX",
                "message": "Unterminated regular expression literal at end of input.",
                "line": _line_at(source, n),
                "rule": None,
            }
        )
    return "".join(out), errors


def _find_matching_brace(text: str, open_pos: int) -> int | None:
    """Find the closing `}` for a YARA rule starting at `open_pos`, skipping strings/regexes/hex."""
    n = len(text)
    depth = 0
    i = open_pos
    in_string = False
    in_regex = False
    last_non_ws = ""
    word_buf: list[str] = []
    last_word = ""

    while i < n:
        ch = text[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if in_regex:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "/":
                in_regex = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            last_non_ws = ch
            word_buf.clear()
            i += 1
            continue
        if ch == "/" and (last_non_ws == "=" or last_word == "matches"):
            in_regex = True
            last_non_ws = ch
            word_buf.clear()
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        if ch.isalnum() or ch == "_":
            word_buf.append(ch)
        else:
            if word_buf:
                last_word = "".join(word_buf)
                word_buf.clear()
        if not ch.isspace():
            last_non_ws = ch
        i += 1
    return None


def _mask_literals(text: str) -> str:
    """Replace contents of strings, regexes, and hex blocks with spaces preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    in_regex = False
    in_hex = False
    last_non_ws = ""
    word_buf: list[str] = []
    last_word = ""

    while i < n:
        ch = text[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            out.append("\n" if ch == "\n" else " ")
            if ch == '"':
                in_string = False
            i += 1
            continue
        if in_regex:
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            out.append("\n" if ch == "\n" else " ")
            if ch == "/":
                in_regex = False
            i += 1
            continue
        if in_hex:
            out.append("\n" if ch == "\n" else " ")
            if ch == "}":
                in_hex = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(" ")
            last_non_ws = ch
            word_buf.clear()
            i += 1
            continue
        if ch == "/" and (last_non_ws == "=" or last_word == "matches"):
            in_regex = True
            out.append(" ")
            last_non_ws = ch
            word_buf.clear()
            i += 1
            continue
        if ch == "{" and last_non_ws == "=":
            in_hex = True
            out.append(" ")
            last_non_ws = ch
            word_buf.clear()
            i += 1
            continue
        out.append(ch)
        if ch.isalnum() or ch == "_":
            word_buf.append(ch)
        else:
            if word_buf:
                last_word = "".join(word_buf)
                word_buf.clear()
        if not ch.isspace():
            last_non_ws = ch
        i += 1
    return "".join(out)


def _effective_yara_text_len(raw: str) -> int:
    """Count decoded byte length of a YARA text string literal (excluding outer quotes)."""
    count = 0
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\" and i + 1 < n:
            if raw[i + 1] == "x" and i + 3 < n:
                count += 1
                i += 4
                continue
            count += 1
            i += 2
            continue
        count += 1
        i += 1
    return count


def _has_unbounded_regex(pattern: str) -> bool:
    """Return True if regex contains an unescaped unbounded `.*` or `.+` outside char classes."""
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
            i += 1
            continue
        if ch == "]" and in_class:
            in_class = False
            i += 1
            continue
        if not in_class and ch == "." and i + 1 < n and pattern[i + 1] in ("*", "+"):
            return True
        i += 1
    return False


def _validate_yara_hex(
    hex_body: str,
    rule_name: str,
    str_id: str,
    line: int,
    errors: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
) -> int:
    """Validate YARA hex byte pattern `{ ... }`, returning count of fixed concrete bytes."""
    body = hex_body.strip()
    if not body:
        errors.append(
            {
                "code": "EMPTY_HEX_STRING",
                "message": f"Hex string {str_id} is empty.",
                "line": line,
                "rule": rule_name,
            }
        )
        return 0

    # Tokenize into parens, pipes, jumps `[...]`, bitwise `&`, tilde `~`, or hex words.
    tokens = _YARA_HEX_TOKEN_RE.findall(body)
    if not tokens:
        errors.append(
            {
                "code": "EMPTY_HEX_STRING",
                "message": f"Hex string {str_id} contains no tokens.",
                "line": line,
                "rule": rule_name,
            }
        )
        return 0
    if len(tokens) > MAX_YARA_HEX_TOKENS:
        errors.append(
            {
                "code": "HEX_STRING_TOO_LARGE",
                "message": f"Hex string {str_id} exceeds maximum token count ({MAX_YARA_HEX_TOKENS}).",
                "line": line,
                "rule": rule_name,
            }
        )
        return 0

    paren_depth = 0
    fixed_bytes = 0
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "(":
            paren_depth += 1
            if paren_depth > MAX_YARA_HEX_GROUP_DEPTH:
                errors.append(
                    {
                        "code": "HEX_GROUP_TOO_DEEP",
                        "message": f"Hex string {str_id} exceeds maximum group nesting depth ({MAX_YARA_HEX_GROUP_DEPTH}).",
                        "line": line,
                        "rule": rule_name,
                    }
                )
                return fixed_bytes
        elif tok == ")":
            paren_depth -= 1
            if paren_depth < 0:
                errors.append(
                    {
                        "code": "UNBALANCED_HEX_GROUP",
                        "message": f"Hex string {str_id} has an unmatched ')'.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
                return fixed_bytes
        elif tok == "|":
            if paren_depth == 0:
                errors.append(
                    {
                        "code": "HEX_ALTERNATION_OUTSIDE_GROUP",
                        "message": f"Hex string {str_id} uses '|' outside '( ... )'.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
        elif tok in ("&", "~"):
            if tok == "~":
                if idx + 1 >= len(tokens) or not _HEX_BYTE_RE.fullmatch(tokens[idx + 1]):
                    errors.append(
                        {
                            "code": "INVALID_HEX_NOT",
                            "message": f"Hex string {str_id} has invalid '~' negation operand.",
                            "line": line,
                            "rule": rule_name,
                        }
                    )
            else:
                if idx == 0 or idx + 1 >= len(tokens) or not _HEX_BYTE_RE.fullmatch(tokens[idx + 1]):
                    errors.append(
                        {
                            "code": "INVALID_HEX_MASK",
                            "message": f"Hex string {str_id} has invalid '&' mask operand.",
                            "line": line,
                            "rule": rule_name,
                        }
                    )
                else:
                    idx += 1  # mask operand belongs to the preceding byte
        elif tok.startswith("["):
            m = _HEX_JUMP_RE.fullmatch(tok)
            if not m:
                errors.append(
                    {
                        "code": "INVALID_HEX_JUMP",
                        "message": f"Hex string {str_id} has invalid jump syntax {tok[:32]!r}.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
            else:
                lo_s, hi_s = m.group(1), m.group(2)
                is_range = "-" in tok
                if not lo_s and not hi_s:
                    warnings.append(
                        {
                            "code": "LARGE_HEX_JUMP",
                            "message": f"Hex string {str_id} uses unbounded jump '[-]', which degrades scan speed.",
                            "line": line,
                            "rule": rule_name,
                        }
                    )
                elif len(lo_s) > 9 or (hi_s is not None and len(hi_s) > 9):
                    errors.append(
                        {
                            "code": "OVERSIZED_HEX_JUMP",
                            "message": f"Hex string {str_id} jump exceeds maximum allowed bound ({MAX_YARA_HEX_JUMP}).",
                            "line": line,
                            "rule": rule_name,
                        }
                    )
                else:
                    lo = int(lo_s) if lo_s else 0
                    hi = int(hi_s) if hi_s else None
                    if is_range and hi is not None and lo > hi:
                        errors.append(
                            {
                                "code": "INVALID_HEX_JUMP_RANGE",
                                "message": f"Hex string {str_id} jump {tok} has min > max.",
                                "line": line,
                                "rule": rule_name,
                            }
                        )
                    elif lo > MAX_YARA_HEX_JUMP or (hi is not None and hi > MAX_YARA_HEX_JUMP):
                        errors.append(
                            {
                                "code": "OVERSIZED_HEX_JUMP",
                                "message": f"Hex string {str_id} jump {tok} exceeds maximum allowed bound ({MAX_YARA_HEX_JUMP}).",
                                "line": line,
                                "rule": rule_name,
                            }
                        )
                    elif (hi is not None and hi > 256) or lo > 256 or (is_range and hi is None):
                        warnings.append(
                            {
                                "code": "LARGE_HEX_JUMP",
                                "message": f"Hex string {str_id} jump {tok} is unbounded or >256 bytes.",
                                "line": line,
                                "rule": rule_name,
                            }
                        )
        else:
            if not _HEX_BYTE_RE.fullmatch(tok):
                errors.append(
                    {
                        "code": "INVALID_HEX_BYTE",
                        "message": f"Hex string {str_id} contains invalid hex byte token {tok[:32]!r}.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
            elif "?" not in tok:
                fixed_bytes += 1
        idx += 1

    if paren_depth != 0:
        errors.append(
            {
                "code": "UNBALANCED_HEX_GROUP",
                "message": f"Hex string {str_id} has an unclosed '(' alternation group.",
                "line": line,
                "rule": rule_name,
            }
        )
    if "[" in body and body.count("[") != body.count("]"):
        errors.append(
            {
                "code": "INVALID_HEX_JUMP",
                "message": f"Hex string {str_id} has unbalanced '[' / ']' jump brackets.",
                "line": line,
                "rule": rule_name,
            }
        )
    return fixed_bytes


def _consume_yara_modifiers(
    section_text: str,
    start_pos: int,
    allowed: frozenset[str],
    rule_name: str,
    str_id: str,
    line: int,
    errors: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
) -> tuple[list[str], int]:
    """Consume trailing string modifiers up to the next `$` declaration or end of section."""
    mods: list[str] = []
    seen_mods: set[str] = set()
    reported_dup_mods: set[str] = set()
    pos = start_pos
    n = len(section_text)
    while pos < n:
        while pos < n and section_text[pos].isspace():
            pos += 1
        if pos >= n or section_text[pos] == "$":
            break
        m = _YARA_MOD_RE.match(section_text, pos)
        if not m:
            snippet = section_text[pos : pos + 16].splitlines()[0]
            errors.append(
                {
                    "code": "INVALID_STRING_MODIFIER",
                    "message": f"Unexpected token {snippet!r} after string {str_id}.",
                    "line": line,
                    "rule": rule_name,
                }
            )
            nl = section_text.find("\n", pos)
            pos = n if nl == -1 else nl + 1
            break
        mod_name = m.group(1)
        mod_arg = m.group(2)
        pos = m.end()
        if mod_name not in allowed:
            errors.append(
                {
                    "code": "INVALID_STRING_MODIFIER",
                    "message": f"Unsupported modifier {mod_name!r} for string {str_id}.",
                    "line": line,
                    "rule": rule_name,
                }
            )
            continue
        if mod_arg is not None and mod_name not in ("xor", "base64", "base64wide"):
            errors.append(
                {
                    "code": "INVALID_STRING_MODIFIER",
                    "message": f"Modifier {mod_name!r} on string {str_id} does not accept arguments.",
                    "line": line,
                    "rule": rule_name,
                }
            )
            continue
        if mod_name in seen_mods:
            if mod_name not in reported_dup_mods:
                reported_dup_mods.add(mod_name)
                errors.append(
                    {
                        "code": "DUPLICATE_STRING_MODIFIER",
                        "message": f"String {str_id} repeats modifier {mod_name!r} (rejected by YARA-X).",
                        "line": line,
                        "rule": rule_name,
                    }
                )
            continue
        seen_mods.add(mod_name)
        mods.append(mod_name)

    if "nocase" in mods and ("xor" in mods or "base64" in mods or "base64wide" in mods):
        warnings.append(
            {
                "code": "INCOMPATIBLE_MODIFIERS",
                "message": f"String {str_id} combines 'nocase' with xor/base64, which YARA rejects.",
                "line": line,
                "rule": rule_name,
            }
        )
    return mods, pos


def _parse_yara_strings_section(
    section_text: str,
    section_offset: int,
    full_source: str,
    rule_name: str,
    errors: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
    line_index: _LineIndex | None = None,
) -> list[dict[str, Any]]:
    """Parse all `$id = ...` declarations in a YARA `strings:` section."""
    declared: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    i = 0
    n = len(section_text)

    while i < n:
        while i < n and section_text[i].isspace():
            i += 1
        if i >= n:
            break
        decl_start = i
        line = _line_at(full_source, section_offset + decl_start, line_index)
        if len(declared) >= MAX_YARA_STRINGS_PER_RULE:
            errors.append(
                {
                    "code": "TOO_MANY_STRINGS",
                    "message": f"Rule '{rule_name}' exceeds maximum string count ({MAX_YARA_STRINGS_PER_RULE}).",
                    "line": line,
                    "rule": rule_name,
                }
            )
            break
        if section_text[i] != "$":
            bad_tok = section_text[i : i + 20].splitlines()[0]
            errors.append(
                {
                    "code": "INVALID_STRING_DECLARATION",
                    "message": f"Expected '$identifier = ...' in strings section, found {bad_tok!r}.",
                    "line": line,
                    "rule": rule_name,
                }
            )
            nl = section_text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue

        id_match = _YARA_STR_ID_RE.match(section_text, i)
        assert id_match is not None
        str_id = id_match.group(0)
        i = id_match.end()
        if str_id != "$":
            if str_id in seen_names:
                errors.append(
                    {
                        "code": "DUPLICATE_STRING_ID",
                        "message": f"Duplicate string identifier {str_id}.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
            seen_names.add(str_id)

        while i < n and section_text[i].isspace():
            i += 1
        if i >= n or section_text[i] != "=":
            errors.append(
                {
                    "code": "MISSING_ASSIGNMENT",
                    "message": f"Expected '=' after string identifier {str_id}.",
                    "line": line,
                    "rule": rule_name,
                }
            )
            nl = section_text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        i += 1
        while i < n and section_text[i].isspace():
            i += 1
        if i >= n:
            errors.append(
                {
                    "code": "MISSING_STRING_VALUE",
                    "message": f"Missing literal value for string {str_id}.",
                    "line": line,
                    "rule": rule_name,
                }
            )
            break

        kind = "unknown"
        modifiers: list[str] = []

        if section_text[i] == '"':
            kind = "text"
            lit_start = i + 1
            i += 1
            closed = False
            while i < n:
                if section_text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if section_text[i] == '"':
                    closed = True
                    lit_end = i
                    i += 1
                    break
                i += 1
            if not closed:
                errors.append(
                    {
                        "code": "UNTERMINATED_STRING",
                        "message": f"Unterminated text literal for {str_id}.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
                break
            raw_val = section_text[lit_start:lit_end]
            eff_len = _effective_yara_text_len(raw_val)
            if eff_len == 0:
                errors.append(
                    {
                        "code": "EMPTY_STRING",
                        "message": f"Text string {str_id} must not be empty.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
            elif eff_len < 4:
                warnings.append(
                    {
                        "code": "SHORT_STRING",
                        "message": f"String {str_id} is only {eff_len} byte(s); <4-byte strings degrade YARA atom performance.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
            modifiers, i = _consume_yara_modifiers(
                section_text, i, _YARA_TEXT_MODIFIERS, rule_name, str_id, line, errors, warnings
            )

        elif section_text[i] == "{":
            kind = "hex"
            hex_start = i + 1
            close_brace = section_text.find("}", hex_start)
            if close_brace == -1:
                errors.append(
                    {
                        "code": "UNTERMINATED_HEX_STRING",
                        "message": f"Hex string {str_id} is missing closing '}}'.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
                break
            hex_body = section_text[hex_start:close_brace]
            i = close_brace + 1
            fixed = _validate_yara_hex(hex_body, rule_name, str_id, line, errors, warnings)
            if 0 < fixed < 4:
                warnings.append(
                    {
                        "code": "SHORT_STRING",
                        "message": f"Hex string {str_id} has only {fixed} fixed byte(s); <4 fixed bytes degrade YARA atom performance.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
            modifiers, i = _consume_yara_modifiers(
                section_text, i, _YARA_HEX_MODIFIERS, rule_name, str_id, line, errors, warnings
            )

        elif section_text[i] == "/":
            kind = "regex"
            rx_start = i + 1
            i += 1
            closed = False
            while i < n:
                if section_text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if section_text[i] == "/":
                    closed = True
                    rx_end = i
                    i += 1
                    break
                i += 1
            if not closed:
                errors.append(
                    {
                        "code": "UNTERMINATED_REGEX",
                        "message": f"Unterminated regex literal for {str_id}.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
                break
            pattern = section_text[rx_start:rx_end]
            # Parse immediate flags directly attached to closing `/` (e.g. `/foo/is`).
            flag_match = _YARA_RX_FLAGS_RE.match(section_text, i)
            flags_str = ""
            if flag_match:
                flags_str = flag_match.group(1)
                i = flag_match.end()
                bad_flags = [f for f in flags_str if f not in ("i", "s")]
                if bad_flags:
                    errors.append(
                        {
                            "code": "INVALID_REGEX_FLAG",
                            "message": f"Regex {str_id} has unsupported flag(s) {''.join(bad_flags)!r} (allowed: i, s).",
                            "line": line,
                            "rule": rule_name,
                        }
                    )
                if len(flags_str) != len(set(flags_str)):
                    dup_flags = sorted({f for f in flags_str if flags_str.count(f) > 1})
                    errors.append(
                        {
                            "code": "DUPLICATE_STRING_MODIFIER",
                            "message": f"Regex {str_id} repeats inline flag(s) {''.join(dup_flags)!r} (rejected by YARA-X).",
                            "line": line,
                            "rule": rule_name,
                        }
                    )
            if not pattern:
                errors.append(
                    {
                        "code": "EMPTY_REGEX",
                        "message": f"Regex string {str_id} must not be empty.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
            else:
                compiled_ok = True
                try:
                    re.compile(pattern)
                except re.error as exc:
                    compiled_ok = False
                    errors.append(
                        {
                            "code": "INVALID_REGEX",
                            "message": f"Regex {str_id} failed to compile: {exc}",
                            "line": line,
                            "rule": rule_name,
                        }
                    )
                if compiled_ok:
                    redos_reason = _check_regex_safety(pattern)
                    if redos_reason is not None:
                        warnings.append(
                            {
                                "code": "REDOS_RISK_REGEX",
                                "message": f"Regex {str_id} has backtracking/complexity risk: {redos_reason}",
                                "line": line,
                                "rule": rule_name,
                            }
                        )
                if _has_unbounded_regex(pattern):
                    warnings.append(
                        {
                            "code": "UNBOUNDED_REGEX",
                            "message": f"Regex {str_id} contains unbounded '.*' or '.+'; consider bounded quantifiers like '.{{0,64}}'.",
                            "line": line,
                            "rule": rule_name,
                        }
                    )
            modifiers, i = _consume_yara_modifiers(
                section_text, i, _YARA_REGEX_MODIFIERS, rule_name, str_id, line, errors, warnings
            )
        else:
            bad = section_text[i : i + 20].splitlines()[0]
            errors.append(
                {
                    "code": "INVALID_STRING_LITERAL",
                    "message": f"String {str_id} must start with '\"', '{{', or '/', found {bad!r}.",
                    "line": line,
                    "rule": rule_name,
                }
            )
            nl = section_text.find("\n", i)
            i = n if nl == -1 else nl + 1

        declared.append(
            {
                "id": str_id,
                "kind": kind,
                "modifiers": modifiers,
                "line": line,
            }
        )

    return declared


def _parse_yara_meta_section(
    section_text: str,
    section_offset: int,
    full_source: str,
    rule_name: str,
    errors: list[dict[str, Any]],
    line_index: _LineIndex | None = None,
) -> dict[str, Any]:
    """Parse `key = value` pairs in a YARA `meta:` section."""
    meta: dict[str, Any] = {}
    pos = 0
    n = len(section_text)
    while pos < n:
        while pos < n and section_text[pos].isspace():
            pos += 1
        if pos >= n:
            break
        m = _YARA_META_ENTRY_RE.match(section_text, pos)
        if not m:
            line = _line_at(full_source, section_offset + pos, line_index)
            snippet = section_text[pos : pos + 30].splitlines()[0]
            errors.append(
                {
                    "code": "INVALID_META_ENTRY",
                    "message": f"Invalid meta entry near {snippet!r}.",
                    "line": line,
                    "rule": rule_name,
                }
            )
            nl = section_text.find("\n", pos)
            pos = n if nl == -1 else nl + 1
            continue
        k, raw_v = m.group(1), m.group(2)
        if raw_v.startswith('"'):
            val: Any = raw_v[1:-1]
        elif raw_v == "true":
            val = True
        elif raw_v == "false":
            val = False
        else:
            if len(raw_v) > 64:
                line = _line_at(full_source, section_offset + pos, line_index)
                errors.append(
                    {
                        "code": "INVALID_META_ENTRY",
                        "message": f"Numeric meta value for '{k}' exceeds maximum length.",
                        "line": line,
                        "rule": rule_name,
                    }
                )
                pos = m.end()
                continue
            val = int(raw_v, 0)
        meta[k] = val
        pos = m.end()
    return meta


def _validate_yara_condition(
    cond_text: str,
    cond_offset: int,
    full_source: str,
    rule_name: str,
    declared_strings: list[dict[str, Any]],
    errors: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
    line_index: _LineIndex | None = None,
) -> None:
    """Validate YARA `condition:` syntax, balanced parens, and string references."""
    cond_line = _line_at(full_source, cond_offset, line_index)
    if not cond_text.strip():
        errors.append(
            {
                "code": "EMPTY_CONDITION",
                "message": "Rule 'condition:' section is empty.",
                "line": cond_line,
                "rule": rule_name,
            }
        )
        return

    masked = _mask_literals(cond_text)
    # Check balanced parentheses and nesting depth
    depth = 0
    max_depth = 0
    for idx, ch in enumerate(masked):
        if ch == "(":
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif ch == ")":
            depth -= 1
            if depth < 0:
                errors.append(
                    {
                        "code": "UNBALANCED_PARENTHESES",
                        "message": "Unmatched ')' in condition.",
                        "line": _line_at(full_source, cond_offset + idx, line_index),
                        "rule": rule_name,
                    }
                )
                return
    if depth != 0:
        errors.append(
            {
                "code": "UNBALANCED_PARENTHESES",
                "message": "Unclosed '(' in condition.",
                "line": cond_line,
                "rule": rule_name,
            }
        )
    if max_depth > MAX_YARA_COND_DEPTH:
        errors.append(
            {
                "code": "CONDITION_TOO_DEEP",
                "message": f"Condition parenthesis nesting ({max_depth}) exceeds maximum depth ({MAX_YARA_COND_DEPTH}).",
                "line": cond_line,
                "rule": rule_name,
            }
        )

    declared_ids = [s["id"] for s in declared_strings]
    declared_named = {sid for sid in declared_ids if sid != "$"}
    used_ids: set[str] = set()

    # Check `them` keyword
    if re.search(r"\bthem\b", masked):
        if not declared_ids:
            errors.append(
                {
                    "code": "UNDEFINED_STRING_REF",
                    "message": "Condition references 'them' but no strings are declared.",
                    "line": cond_line,
                    "rule": rule_name,
                }
            )
        else:
            used_ids.update(declared_named)

    # Check string references: `$var`, `$prefix*`, `#var`, `@var`, `!var`
    for m in _YARA_COND_REF_RE.finditer(masked):
        sigil, ident, wildcard = m.group(1), m.group(2), m.group(3)
        ref_line = _line_at(full_source, cond_offset + m.start(), line_index)
        if sigil == "$" and not ident:
            if wildcard:
                if not declared_ids:
                    errors.append(
                        {
                            "code": "UNDEFINED_STRING_REF",
                            "message": "Condition references '$*' but no strings are declared.",
                            "line": ref_line,
                            "rule": rule_name,
                        }
                    )
                else:
                    used_ids.update(declared_named)
            else:
                # Bare `$` (allowed inside `for ... of ... : ( $ ... )`)
                if not declared_ids:
                    errors.append(
                        {
                            "code": "UNDEFINED_STRING_REF",
                            "message": "Condition references anonymous '$' but no strings are declared.",
                            "line": ref_line,
                            "rule": rule_name,
                        }
                    )
            continue
        if sigil in ("#", "@", "!") and not ident:
            continue
        if wildcard and sigil == "$":
            prefix = "$" + ident
            matched = [sid for sid in declared_named if sid.startswith(prefix)]
            if not matched:
                errors.append(
                    {
                        "code": "UNDEFINED_STRING_REF",
                        "message": f"Wildcard string reference '{prefix}*' matches no declared string.",
                        "line": ref_line,
                        "rule": rule_name,
                    }
                )
            else:
                used_ids.update(matched)
        else:
            target_id = "$" + ident
            if target_id not in declared_named:
                errors.append(
                    {
                        "code": "UNDEFINED_STRING_REF",
                        "message": f"Condition references undeclared string '{sigil}{ident}'.",
                        "line": ref_line,
                        "rule": rule_name,
                    }
                )
            else:
                used_ids.add(target_id)

    for s in declared_strings:
        if s["id"] != "$" and s["id"] not in used_ids:
            warnings.append(
                {
                    "code": "UNUSED_STRING",
                    "message": f"Declared string {s['id']} is never referenced in condition.",
                    "line": s["line"],
                    "rule": rule_name,
                }
            )


def validate_yara(rule_text: str) -> dict[str, Any]:
    """Validate and lint one or more YARA / YARA-X rules offline."""
    if not isinstance(rule_text, str):
        return {
            "valid": False,
            "rule_count": 0,
            "rules": [],
            "errors": [
                {
                    "code": "INVALID_INPUT",
                    "message": "YARA rule input must be a string.",
                    "line": 1,
                    "rule": None,
                }
            ],
            "warnings": [],
        }

    if "\x00" in rule_text:
        return {
            "valid": False,
            "rule_count": 0,
            "rules": [],
            "errors": [
                {
                    "code": "INVALID_CONTROL_CHAR",
                    "message": "YARA rule source contains raw NUL byte (use '\\x00' escape inside literals).",
                    "line": 1,
                    "rule": None,
                }
            ],
            "warnings": [],
        }

    if len(rule_text.encode("utf-8")) > MAX_RULE_BYTES:
        return {
            "valid": False,
            "rule_count": 0,
            "rules": [],
            "errors": [
                {
                    "code": "INPUT_TOO_LARGE",
                    "message": f"YARA input exceeds maximum size ({MAX_RULE_BYTES} bytes).",
                    "line": 1,
                    "rule": None,
                }
            ],
            "warnings": [],
        }

    if not rule_text.strip():
        return {
            "valid": False,
            "rule_count": 0,
            "rules": [],
            "errors": [
                {
                    "code": "EMPTY_RULE",
                    "message": "YARA rule source is empty.",
                    "line": 1,
                    "rule": None,
                }
            ],
            "warnings": [],
        }

    cleaned, errors = _strip_yara_comments(rule_text)
    line_index = _LineIndex(cleaned)
    warnings: list[dict[str, Any]] = []
    imports: list[str] = []
    rules: list[dict[str, Any]] = []
    seen_rule_names: set[str] = set()

    pos = 0
    n = len(cleaned)

    while pos < n:
        while pos < n and cleaned[pos].isspace():
            pos += 1
        if pos >= n:
            break

        imp = _YARA_IMPORT_RE.match(cleaned, pos)
        if imp:
            kw, target = imp.group(1), imp.group(2)
            if kw == "import":
                imports.append(target)
                if target not in _YARA_STANDARD_MODULES:
                    warnings.append(
                        {
                            "code": "UNKNOWN_IMPORT_MODULE",
                            "message": f"Unknown YARA/YARA-X module import {target!r} (not in standard module list).",
                            "line": line_index.line_at(pos),
                            "rule": None,
                        }
                    )
            pos = imp.end()
            continue

        if len(rules) >= MAX_YARA_RULES:
            errors.append(
                {
                    "code": "TOO_MANY_RULES",
                    "message": f"YARA input exceeds maximum rule count ({MAX_YARA_RULES}).",
                    "line": line_index.line_at(pos),
                    "rule": None,
                }
            )
            break

        hdr = _YARA_HEADER_RE.match(cleaned, pos)
        if not hdr:
            line = line_index.line_at(pos)
            snippet = cleaned[pos : pos + 40].splitlines()[0].strip()
            errors.append(
                {
                    "code": "INVALID_RULE_HEADER",
                    "message": f"Malformed rule header or unexpected top-level syntax near {snippet!r}.",
                    "line": line,
                    "rule": None,
                }
            )
            break

        rule_line = line_index.line_at(pos)
        raw_mods = hdr.group(1).split()
        rule_name = hdr.group(2)
        raw_tags = hdr.group(3).split() if hdr.group(3) else []
        open_brace_pos = hdr.end() - 1

        if len(raw_mods) != len(set(raw_mods)):
            errors.append(
                {
                    "code": "DUPLICATE_RULE_MODIFIER",
                    "message": f"Rule '{rule_name}' repeats modifier(s).",
                    "line": rule_line,
                    "rule": rule_name,
                }
            )

        if not _YARA_IDENT_RE.fullmatch(rule_name) or rule_name in _YARA_KEYWORDS:
            errors.append(
                {
                    "code": "INVALID_RULE_NAME",
                    "message": f"Invalid or reserved rule identifier {rule_name!r}.",
                    "line": rule_line,
                    "rule": rule_name,
                }
            )

        if rule_name in seen_rule_names:
            errors.append(
                {
                    "code": "DUPLICATE_RULE_NAME",
                    "message": f"Duplicate rule name '{rule_name}'.",
                    "line": rule_line,
                    "rule": rule_name,
                }
            )
        seen_rule_names.add(rule_name)

        for tag in raw_tags:
            if not _YARA_IDENT_RE.fullmatch(tag) or tag in _YARA_KEYWORDS:
                errors.append(
                    {
                        "code": "INVALID_RULE_TAG",
                        "message": f"Invalid rule tag {tag!r} on rule '{rule_name}'.",
                        "line": rule_line,
                        "rule": rule_name,
                    }
                )

        close_brace_pos = _find_matching_brace(cleaned, open_brace_pos)
        if close_brace_pos is None:
            errors.append(
                {
                    "code": "UNBALANCED_BRACES",
                    "message": f"Rule '{rule_name}' is missing its closing '}}'.",
                    "line": rule_line,
                    "rule": rule_name,
                }
            )
            break

        body_offset = open_brace_pos + 1
        body = cleaned[body_offset:close_brace_pos]
        masked_body = _mask_literals(body)

        sec_matches = list(_YARA_SECTION_RE.finditer(masked_body))
        sections: dict[str, tuple[int, int, str]] = {}
        order_rank = {"meta": 0, "strings": 1, "condition": 2}
        last_rank = -1

        for idx_s, sm in enumerate(sec_matches):
            sec_name = sm.group(1)
            sec_line = line_index.line_at(body_offset + sm.start())
            if sec_name in sections:
                errors.append(
                    {
                        "code": "DUPLICATE_SECTION",
                        "message": f"Duplicate '{sec_name}:' section in rule '{rule_name}'.",
                        "line": sec_line,
                        "rule": rule_name,
                    }
                )
                continue
            if order_rank[sec_name] < last_rank:
                errors.append(
                    {
                        "code": "SECTION_ORDER",
                        "message": f"Section '{sec_name}:' is out of order (expected meta -> strings -> condition).",
                        "line": sec_line,
                        "rule": rule_name,
                    }
                )
            last_rank = order_rank[sec_name]
            content_start = sm.end()
            content_end = sec_matches[idx_s + 1].start() if idx_s + 1 < len(sec_matches) else len(body)
            sections[sec_name] = (
                body_offset + content_start,
                sec_line,
                body[content_start:content_end],
            )

        # Check for stray content before first section
        if sec_matches:
            preamble = body[: sec_matches[0].start()].strip()
            if preamble:
                errors.append(
                    {
                        "code": "UNEXPECTED_RULE_CONTENT",
                        "message": f"Unexpected content before '{sec_matches[0].group(1)}:' in rule '{rule_name}'.",
                        "line": rule_line,
                        "rule": rule_name,
                    }
                )

        meta_dict: dict[str, Any] = {}
        if "meta" in sections:
            m_off, _, m_text = sections["meta"]
            meta_dict = _parse_yara_meta_section(
                m_text, m_off, cleaned, rule_name, errors, line_index
            )
        else:
            warnings.append(
                {
                    "code": "MISSING_META",
                    "message": f"Rule '{rule_name}' has no 'meta:' section (recommended: description, author).",
                    "line": rule_line,
                    "rule": rule_name,
                }
            )

        if "meta" in sections:
            missing_advisory = [f for f in ("description", "author") if f not in meta_dict]
            if missing_advisory:
                warnings.append(
                    {
                        "code": "INCOMPLETE_META",
                        "message": f"Rule '{rule_name}' meta is missing recommended field(s): {', '.join(missing_advisory)}.",
                        "line": sections["meta"][1],
                        "rule": rule_name,
                    }
                )

        declared_strings: list[dict[str, Any]] = []
        if "strings" in sections:
            s_off, _, s_text = sections["strings"]
            declared_strings = _parse_yara_strings_section(
                s_text, s_off, cleaned, rule_name, errors, warnings, line_index
            )

        cond_summary = ""
        if "condition" not in sections:
            errors.append(
                {
                    "code": "MISSING_CONDITION",
                    "message": f"Rule '{rule_name}' is missing the mandatory 'condition:' section.",
                    "line": rule_line,
                    "rule": rule_name,
                }
            )
        else:
            c_off, _, c_text = sections["condition"]
            cond_summary = " ".join(c_text.strip().split())
            _validate_yara_condition(
                c_text, c_off, cleaned, rule_name, declared_strings, errors, warnings, line_index
            )

        rules.append(
            {
                "name": rule_name,
                "modifiers": raw_mods,
                "tags": raw_tags,
                "meta": meta_dict,
                "strings": declared_strings,
                "condition": cond_summary,
                "line": rule_line,
            }
        )
        pos = close_brace_pos + 1

    if not rules and not errors:
        errors.append(
            {
                "code": "NO_RULES_FOUND",
                "message": "No YARA rules found in input.",
                "line": 1,
                "rule": None,
            }
        )

    return {
        "valid": len(errors) == 0,
        "rule_count": len(rules),
        "imports": imports,
        "rules": rules,
        "errors": errors,
        "warnings": warnings,
    }


# ===========================================================================
# 2. SIGMA CONDITION AST PARSER
# ===========================================================================


@dataclass(frozen=True)
class IdentNode:
    name: str


@dataclass(frozen=True)
class NotNode:
    child: Any


@dataclass(frozen=True)
class BinOpNode:
    op: str  # "and" or "or"
    items: tuple[Any, ...]


@dataclass(frozen=True)
class QuantifierNode:
    quantifier: str | int  # "all", "any", or positive int
    target: str  # "them" or wildcard/prefix pattern


class ConditionParseError(ValueError):
    """Raised when a Sigma `detection.condition` string cannot be parsed."""


_COND_TOKEN_RE = re.compile(r"\(|\)|\||[^\s()|]+")


def parse_sigma_condition(condition: str) -> tuple[Any, bool]:
    """Parse a Sigma `detection.condition` expression into an AST.

    Returns `(ast_node, has_aggregation_pipe)`.
    """
    if not isinstance(condition, str) or not condition.strip():
        raise ConditionParseError("Condition expression is empty.")
    if len(condition) > MAX_CONDITION_CHARS:
        raise ConditionParseError(
            f"Condition expression exceeds maximum length ({MAX_CONDITION_CHARS} characters)."
        )

    tokens = _COND_TOKEN_RE.findall(condition)
    if len(tokens) > MAX_CONDITION_TOKENS:
        raise ConditionParseError(
            f"Condition expression exceeds maximum token count ({MAX_CONDITION_TOKENS})."
        )
    has_pipe = False
    if "|" in tokens:
        pipe_idx = tokens.index("|")
        tokens = tokens[:pipe_idx]
        has_pipe = True
        if not tokens:
            raise ConditionParseError("Condition has nothing before aggregation pipe '|'.")

    pos = 0
    n = len(tokens)

    def peek() -> str | None:
        return tokens[pos] if pos < n else None

    def consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or(depth: int) -> Any:
        if depth > MAX_CONDITION_DEPTH:
            raise ConditionParseError(
                f"Condition nesting exceeds maximum depth ({MAX_CONDITION_DEPTH})."
            )
        left = parse_and(depth)
        items = [left]
        while (tok := peek()) is not None and tok.lower() == "or":
            consume()
            items.append(parse_and(depth))
        return items[0] if len(items) == 1 else BinOpNode("or", tuple(items))

    def parse_and(depth: int) -> Any:
        if depth > MAX_CONDITION_DEPTH:
            raise ConditionParseError(
                f"Condition nesting exceeds maximum depth ({MAX_CONDITION_DEPTH})."
            )
        left = parse_not(depth)
        items = [left]
        while (tok := peek()) is not None and tok.lower() == "and":
            consume()
            items.append(parse_not(depth))
        return items[0] if len(items) == 1 else BinOpNode("and", tuple(items))

    def parse_not(depth: int) -> Any:
        if depth > MAX_CONDITION_DEPTH:
            raise ConditionParseError(
                f"Condition nesting exceeds maximum depth ({MAX_CONDITION_DEPTH})."
            )
        tok = peek()
        if tok is not None and tok.lower() == "not":
            consume()
            return NotNode(parse_not(depth + 1))
        return parse_primary(depth)

    def parse_primary(depth: int) -> Any:
        if depth > MAX_CONDITION_DEPTH:
            raise ConditionParseError(
                f"Condition nesting exceeds maximum depth ({MAX_CONDITION_DEPTH})."
            )
        tok = peek()
        if tok is None:
            raise ConditionParseError("Unexpected end of condition expression.")
        if tok == "(":
            consume()
            expr = parse_or(depth + 1)
            if peek() != ")":
                raise ConditionParseError("Unclosed '(' in condition expression.")
            consume()
            return expr
        if tok == ")":
            raise ConditionParseError("Unexpected ')' in condition expression.")
        low = tok.lower()
        if low in ("and", "or", "of"):
            raise ConditionParseError(f"Unexpected operator {tok!r} in condition expression.")

        # Quantifier form: `<N|all|any> of <them|pattern>`
        if pos + 1 < n and tokens[pos + 1].lower() == "of":
            q_raw = consume().lower()
            consume()  # 'of'
            target = peek()
            if target is None or target in ("(", ")"):
                raise ConditionParseError(f"Missing target after '{q_raw} of'.")
            target_tok = consume()
            if q_raw == "all":
                q_val: str | int = "all"
            elif q_raw == "any":
                q_val = "any"
            elif q_raw.isdigit() and len(q_raw) <= 6 and int(q_raw) >= 1:
                q_val = int(q_raw)
            else:
                raise ConditionParseError(
                    f"Invalid quantifier {q_raw!r} before 'of' (expected positive integer, 'all', or 'any')."
                )
            return QuantifierNode(q_val, target_tok)

        ident = consume()
        if ident.lower() == "them":
            raise ConditionParseError("Keyword 'them' must be used with '1 of them' or 'all of them'.")
        return IdentNode(ident)

    ast = parse_or(0)
    if pos < n:
        raise ConditionParseError(f"Unexpected trailing token {tokens[pos]!r} in condition.")
    return ast, has_pipe


def _resolve_quantifier_selections(target: str, selection_names: list[str]) -> list[str]:
    if target.lower() == "them":
        return list(selection_names)
    return [name for name in selection_names if _match_sigma_wildcard(name, target, cased=True)]


def _collect_condition_refs(
    node: Any,
    selection_names: list[str],
    used: set[str],
    errors: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
) -> None:
    if isinstance(node, IdentNode):
        if node.name not in selection_names:
            errors.append(
                {
                    "code": "UNDEFINED_SELECTION",
                    "message": f"Condition references selection {node.name!r}, which is not defined in 'detection'.",
                }
            )
        else:
            used.add(node.name)
    elif isinstance(node, NotNode):
        _collect_condition_refs(node.child, selection_names, used, errors, warnings)
    elif isinstance(node, BinOpNode):
        for item in node.items:
            _collect_condition_refs(item, selection_names, used, errors, warnings)
    elif isinstance(node, QuantifierNode):
        matched = _resolve_quantifier_selections(node.target, selection_names)
        if not matched:
            errors.append(
                {
                    "code": "UNMATCHED_WILDCARD_SELECTION",
                    "message": f"Condition quantifier '{node.quantifier} of {node.target}' matches no selections in 'detection'.",
                }
            )
        else:
            used.update(matched)
            if isinstance(node.quantifier, int) and node.quantifier > len(matched):
                warnings.append(
                    {
                        "code": "QUANTIFIER_EXCEEDS_SELECTIONS",
                        "message": f"Quantifier '{node.quantifier} of {node.target}' requires {node.quantifier} selections but only {len(matched)} match.",
                    }
                )


# ===========================================================================
# 3. SIGMA RULE VALIDATOR
# ===========================================================================


def _validate_selection_modifiers(
    sel_name: str,
    sel_value: Any,
    errors: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
) -> None:
    """Validate field modifiers and regex patterns inside a Sigma detection selection."""
    dicts_to_check: list[dict[str, Any]] = []
    if isinstance(sel_value, dict):
        dicts_to_check.append(sel_value)
    elif isinstance(sel_value, list):
        for entry in sel_value:
            if isinstance(entry, dict):
                dicts_to_check.append(entry)

    for d in dicts_to_check:
        if not d:
            warnings.append(
                {
                    "code": "EMPTY_SELECTION_MAP",
                    "message": f"Selection {sel_name!r} contains an empty field mapping.",
                }
            )
            continue
        for raw_key, val in d.items():
            parts = str(raw_key).split("|")
            field = parts[0]
            mods = [m.lower() for m in parts[1:] if m]
            if not field:
                errors.append(
                    {
                        "code": "EMPTY_FIELD_NAME",
                        "message": f"Selection {sel_name!r} has a key with an empty field name ({raw_key!r}).",
                    }
                )
            for mod in mods:
                if mod not in _SIGMA_MODIFIERS:
                    warnings.append(
                        {
                            "code": "UNKNOWN_MODIFIER",
                            "message": f"Selection {sel_name!r} uses unrecognized modifier '|{mod}' on field {field!r}.",
                        }
                    )
            if "re" in mods:
                vals = val if isinstance(val, list) else [val]
                for item in vals:
                    if not isinstance(item, str):
                        errors.append(
                            {
                                "code": "INVALID_SIGMA_REGEX",
                                "message": f"Selection {sel_name!r} field {raw_key!r} regex must be a string.",
                            }
                        )
                        continue
                    try:
                        re.compile(item)
                    except re.error as exc:
                        errors.append(
                            {
                                "code": "INVALID_SIGMA_REGEX",
                                "message": f"Selection {sel_name!r} field {raw_key!r} has invalid regex {item[:64]!r}: {exc}",
                            }
                        )
                        continue
                    redos_reason = _check_regex_safety(item)
                    if redos_reason is not None:
                        errors.append(
                            {
                                "code": "UNSAFE_SIGMA_REGEX",
                                "message": f"Selection {sel_name!r} field {raw_key!r} rejected unsafe regex: {redos_reason}",
                            }
                        )
            if "cidr" in mods:
                vals = val if isinstance(val, list) else [val]
                for item in vals:
                    if not isinstance(item, str):
                        errors.append(
                            {
                                "code": "INVALID_CIDR",
                                "message": f"Selection {sel_name!r} field {raw_key!r} CIDR value must be a string.",
                            }
                        )
                        continue
                    try:
                        ipaddress.ip_network(item.strip(), strict=False)
                    except ValueError:
                        errors.append(
                            {
                                "code": "INVALID_CIDR",
                                "message": f"Selection {sel_name!r} field {raw_key!r} has invalid CIDR network {item!r}.",
                            }
                        )
            if any(m in mods for m in ("gt", "gte", "lt", "lte")):
                vals = val if isinstance(val, list) else [val]
                for item in vals:
                    if isinstance(item, bool):
                        errors.append(
                            {
                                "code": "INVALID_NUMERIC_MODIFIER",
                                "message": f"Selection {sel_name!r} field {raw_key!r} numeric comparison does not accept boolean.",
                            }
                        )
                        continue
                    try:
                        num = float(item)
                        if math.isnan(num) or math.isinf(num):
                            raise ValueError("non-finite")
                    except (TypeError, ValueError):
                        errors.append(
                            {
                                "code": "INVALID_NUMERIC_MODIFIER",
                                "message": f"Selection {sel_name!r} field {raw_key!r} requires a finite numeric value (got {item!r}).",
                            }
                        )
            if "exists" in mods and not isinstance(val, bool):
                errors.append(
                    {
                        "code": "INVALID_EXISTS_MODIFIER",
                        "message": f"Selection {sel_name!r} field {raw_key!r} '|exists' modifier requires a boolean value.",
                    }
                )


def _extract_mitre_attack(tags: list[str]) -> dict[str, list[str]]:
    """Extract sorted, deduplicated MITRE ATT&CK tactics and techniques from Sigma tags."""
    tactics: set[str] = set()
    techniques: set[str] = set()
    for tag in tags:
        if not isinstance(tag, str) or not _SIGMA_TAG_RE.fullmatch(tag):
            continue
        if tag in _ATTACK_TACTICS:
            tactics.add(tag[len("attack.") :].replace("_", "-"))
        else:
            m = _ATTACK_TECHNIQUE_ID_RE.fullmatch(tag)
            if m:
                techniques.add(m.group(1).upper())
    return {
        "tactics": sorted(tactics),
        "techniques": sorted(techniques),
    }


def _validate_parsed_sigma(rule: dict[str, Any]) -> dict[str, Any]:
    """Validate an already-parsed Sigma rule dictionary."""
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    title = rule.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append({"code": "MISSING_TITLE", "message": "Required field 'title' must be a non-empty string."})

    rule_id = rule.get("id")
    if rule_id is not None:
        if not isinstance(rule_id, str) or not _UUID_RE.fullmatch(rule_id.strip()):
            errors.append(
                {
                    "code": "INVALID_UUID",
                    "message": f"Optional field 'id' must be a valid UUID (got {rule_id!r}).",
                }
            )

    status = rule.get("status")
    if status is not None:
        if not isinstance(status, str) or status not in _SIGMA_STATUSES:
            errors.append(
                {
                    "code": "INVALID_STATUS",
                    "message": f"Invalid 'status' {status!r}; expected one of: {', '.join(sorted(_SIGMA_STATUSES))}.",
                }
            )

    level = rule.get("level")
    if level is not None:
        if not isinstance(level, str) or level not in _SIGMA_LEVELS:
            errors.append(
                {
                    "code": "INVALID_LEVEL",
                    "message": f"Invalid 'level' {level!r}; expected one of: {', '.join(sorted(_SIGMA_LEVELS))}.",
                }
            )
    else:
        warnings.append({"code": "MISSING_LEVEL", "message": "Recommended field 'level' is not set."})

    for recommended in ("description", "author"):
        val = rule.get(recommended)
        if not isinstance(val, str) or not val.strip():
            warnings.append(
                {
                    "code": f"MISSING_{recommended.upper()}",
                    "message": f"Recommended metadata field '{recommended}' is missing.",
                }
            )

    logsource = rule.get("logsource")
    if not isinstance(logsource, dict) or not logsource:
        errors.append(
            {
                "code": "MISSING_LOGSOURCE",
                "message": "Required field 'logsource' must be a non-empty mapping.",
            }
        )
    else:
        if not any(k in logsource for k in _LOGSOURCE_STANDARD_KEYS):
            warnings.append(
                {
                    "code": "NONSTANDARD_LOGSOURCE",
                    "message": "Logsource has none of the standard keys (category, product, service).",
                }
            )

    tags = rule.get("tags")
    normalized_tags: list[str] = []
    if tags is not None:
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            errors.append(
                {
                    "code": "INVALID_TAGS_TYPE",
                    "message": "Optional field 'tags' must be a list of strings.",
                }
            )
        else:
            normalized_tags = list(tags)
            for tag in normalized_tags:
                if not _SIGMA_TAG_RE.fullmatch(tag):
                    errors.append(
                        {
                            "code": "INVALID_TAG_FORMAT",
                            "message": f"Tag {tag!r} must be lowercase 'namespace.value' (e.g. 'attack.t1059').",
                        }
                    )
                elif tag.startswith("attack."):
                    if tag not in _ATTACK_TACTICS and not _ATTACK_TECHNIQUE_RE.fullmatch(tag):
                        errors.append(
                            {
                                "code": "INVALID_ATTACK_TAG",
                                "message": (
                                    f"MITRE ATT&CK tag {tag!r} is not a recognized tactic or "
                                    "technique ID (expected e.g. 'attack.execution' or 'attack.t1059.001')."
                                ),
                            }
                        )

    detection = rule.get("detection")
    selections: list[str] = []
    condition: Any = None
    if not isinstance(detection, dict) or not detection:
        errors.append(
            {
                "code": "MISSING_DETECTION",
                "message": "Required field 'detection' must be a non-empty mapping.",
            }
        )
    else:
        condition = detection.get("condition")
        selections = [k for k in detection.keys() if k not in ("condition", "timeframe")]
        if not selections:
            errors.append(
                {
                    "code": "NO_SELECTIONS",
                    "message": "'detection' must define at least one selection alongside 'condition'.",
                }
            )
        elif len(selections) > MAX_SELECTIONS:
            errors.append(
                {
                    "code": "TOO_MANY_SELECTIONS",
                    "message": f"'detection' defines {len(selections)} selections, exceeding maximum ({MAX_SELECTIONS}).",
                }
            )
        for sel_name in selections[:MAX_SELECTIONS]:
            _validate_selection_modifiers(sel_name, detection[sel_name], errors, warnings)

        cond_list: list[str] = []
        if isinstance(condition, str) and condition.strip():
            cond_list = [condition]
        elif isinstance(condition, list) and condition and all(isinstance(c, str) and c.strip() for c in condition):
            if len(condition) > MAX_CONDITIONS:
                errors.append(
                    {
                        "code": "TOO_MANY_CONDITIONS",
                        "message": f"'detection.condition' has {len(condition)} entries, exceeding maximum ({MAX_CONDITIONS}).",
                    }
                )
            else:
                cond_list = condition
        else:
            errors.append(
                {
                    "code": "MISSING_CONDITION",
                    "message": "'detection.condition' must be a non-empty string (or list of strings).",
                }
            )

        used_selections: set[str] = set()
        for cond_expr in cond_list:
            try:
                ast, has_pipe = parse_sigma_condition(cond_expr)
            except ConditionParseError as exc:
                errors.append({"code": "INVALID_CONDITION", "message": str(exc)})
                continue
            if has_pipe:
                warnings.append(
                    {
                        "code": "AGGREGATION_CONDITION",
                        "message": "Condition uses aggregation pipe '|'; offline evaluation validates base selection logic only.",
                    }
                )
            _collect_condition_refs(ast, selections[:MAX_SELECTIONS], used_selections, errors, warnings)

        if cond_list and not any(e["code"] == "INVALID_CONDITION" for e in errors):
            for sel_name in selections[:MAX_SELECTIONS]:
                if sel_name not in used_selections:
                    warnings.append(
                        {
                            "code": "UNUSED_SELECTION",
                            "message": f"Selection {sel_name!r} is defined in 'detection' but never referenced in 'condition'.",
                        }
                    )

    mitre_attack = _extract_mitre_attack(normalized_tags)

    return {
        "valid": len(errors) == 0,
        "title": title if isinstance(title, str) else None,
        "id": rule_id if isinstance(rule_id, str) else None,
        "status": status if isinstance(status, str) else None,
        "level": level if isinstance(level, str) else None,
        "logsource": logsource if isinstance(logsource, dict) else None,
        "tags": normalized_tags,
        "mitre_attack": mitre_attack,
        "selections": selections,
        "condition": condition,
        "errors": errors,
        "warnings": warnings,
    }


def validate_sigma(rule_input: Any) -> dict[str, Any]:
    """Validate a Sigma rule (YAML string, JSON string, or dict)."""
    rule, parse_err = parse_sigma_input(rule_input)
    if parse_err is not None or rule is None:
        return {
            "valid": False,
            "title": None,
            "id": None,
            "status": None,
            "level": None,
            "logsource": None,
            "tags": [],
            "mitre_attack": {"tactics": [], "techniques": []},
            "selections": [],
            "condition": None,
            "errors": [{"code": "PARSE_ERROR", "message": parse_err or "Could not parse Sigma rule."}],
            "warnings": [],
        }
    return _validate_parsed_sigma(rule)


# ===========================================================================
# 4. SIGMA-TO-SIEM TRANSLATOR
# ===========================================================================


def _escape_splunk_str(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _escape_kql_str(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _escape_lucene_val(val: str, keep_wildcards: bool = True) -> str:
    special = set('+-&|!(){}[]^"~:\\/')
    if not keep_wildcards:
        special.update({"*", "?"})
    out: list[str] = []
    for ch in val:
        if ch in special:
            out.append("\\" + ch)
        elif ch.isspace():
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _sigma_wildcard_to_regex(pattern: str, anchor: bool = True) -> str:
    """Convert Sigma wildcard string (`*`, `?`, with `\\*`, `\\?` escapes) to regex."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n and pattern[i + 1] in ("*", "?"):
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            if not out or out[-1] != ".*":
                out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        i += 1
    body = "".join(out)
    return f"^{body}$" if anchor else body


def _kql_table_for_logsource(logsource: dict[str, Any]) -> str:
    cat = str(logsource.get("category") or "").lower()
    prod = str(logsource.get("product") or "").lower()
    svc = str(logsource.get("service") or "").lower()
    if cat == "process_creation":
        return "DeviceProcessEvents"
    if cat in ("network_connection", "dns_query", "firewall"):
        return "DeviceNetworkEvents"
    if cat in ("file_event", "file_change", "file_delete", "file_rename", "file_access"):
        return "DeviceFileEvents"
    if cat.startswith("registry_"):
        return "DeviceRegistryEvents"
    if cat == "image_load":
        return "DeviceImageLoadEvents"
    if prod == "linux" or svc in ("syslog", "auditd", "sshd"):
        return "Syslog"
    if prod == "aws" or svc == "cloudtrail":
        return "AWSCloudTrail"
    if prod == "azure" or svc in ("auditlogs", "signinlogs"):
        return "AuditLogs"
    if svc == "powershell":
        return "Event"
    return "SecurityEvent"


def _translate_field_atom(field: str, mods: set[str], value: Any, target: str) -> str:
    """Translate one `(field, modifiers, single_value)` predicate to target SIEM syntax."""
    cased = "cased" in mods
    if "exists" in mods:
        want = bool(value)
        if target == "splunk":
            return f'isnotnull({field})' if want else f'isnull({field})'
        if target == "kql":
            return f'isnotempty({field})' if want else f'isempty({field})'
        if target == "lucene":
            return f"_exists_:{field}" if want else f"NOT _exists_:{field}"
        return f"{field}" if want else ""

    if value is None:
        if target == "splunk":
            return f'NOT {field}=*'
        if target == "kql":
            return f"isempty({field})"
        if target == "lucene":
            return f"NOT _exists_:{field}"
        return ""

    sval = str(value)

    if "cidr" in mods:
        cidr_clean = sval.strip()
        if target == "splunk":
            return f'cidrmatch("{_escape_splunk_str(cidr_clean)}", {field})'
        if target == "kql":
            fn = "ipv6_is_in_range" if ":" in cidr_clean else "ipv4_is_in_range"
            return f'{fn}({field}, "{_escape_kql_str(cidr_clean)}")'
        if target == "lucene":
            return f'{field}:"{_escape_splunk_str(cidr_clean)}"'
        return re.escape(cidr_clean)

    if "re" in mods:
        if target == "splunk":
            return f'match({field}, "{_escape_splunk_str(sval)}")'
        if target == "kql":
            escaped = sval.replace('"', '""')
            return f'{field} matches regex @"{escaped}"'
        if target == "lucene":
            escaped_re = sval.replace("/", r"\/")
            return f"{field}:/{escaped_re}/"
        return sval

    if "contains" in mods:
        if target == "splunk":
            return f'{field}="*{_escape_splunk_str(sval)}*"'
        if target == "kql":
            op = "contains_cs" if cased else "contains"
            return f'{field} {op} "{_escape_kql_str(sval)}"'
        if target == "lucene":
            return f"{field}:*{_escape_lucene_val(sval, keep_wildcards=False)}*"
        return re.escape(sval)

    if "startswith" in mods:
        if target == "splunk":
            return f'{field}="{_escape_splunk_str(sval)}*"'
        if target == "kql":
            op = "startswith_cs" if cased else "startswith"
            return f'{field} {op} "{_escape_kql_str(sval)}"'
        if target == "lucene":
            return f"{field}:{_escape_lucene_val(sval, keep_wildcards=False)}*"
        return f"{re.escape(sval)}"

    if "endswith" in mods:
        if target == "splunk":
            return f'{field}="*{_escape_splunk_str(sval)}"'
        if target == "kql":
            op = "endswith_cs" if cased else "endswith"
            return f'{field} {op} "{_escape_kql_str(sval)}"'
        if target == "lucene":
            return f"{field}:*{_escape_lucene_val(sval, keep_wildcards=False)}"
        return f"{re.escape(sval)}$"

    for cmp_mod, sym in (("gt", ">"), ("gte", ">="), ("lt", "<"), ("lte", "<=")):
        if cmp_mod in mods:
            if target in ("splunk", "kql"):
                return f"{field} {sym} {sval}"
            if target == "lucene":
                if cmp_mod == "gt":
                    return f"{field}:{{{sval} TO *}}"
                if cmp_mod == "gte":
                    return f"{field}:[{sval} TO *]"
                if cmp_mod == "lt":
                    return f"{field}:{{* TO {sval}}}"
                return f"{field}:[* TO {sval}]"
            return re.escape(sval)

    # Default exact / wildcard match
    if target == "splunk":
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return f"{field}={sval}"
        return f'{field}="{_escape_splunk_str(sval)}"'

    if target == "kql":
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return f"{field} == {sval}"
        if "*" in sval or "?" in sval:
            if sval.startswith("*") and sval.endswith("*") and "*" not in sval[1:-1] and "?" not in sval:
                op = "contains_cs" if cased else "contains"
                return f'{field} {op} "{_escape_kql_str(sval[1:-1])}"'
            if sval.startswith("*") and "*" not in sval[1:] and "?" not in sval:
                op = "endswith_cs" if cased else "endswith"
                return f'{field} {op} "{_escape_kql_str(sval[1:])}"'
            if sval.endswith("*") and "*" not in sval[:-1] and "?" not in sval:
                op = "startswith_cs" if cased else "startswith"
                return f'{field} {op} "{_escape_kql_str(sval[:-1])}"'
            rx = _sigma_wildcard_to_regex(sval, anchor=True)
            if not cased:
                rx = "(?i)" + rx
            return f'{field} matches regex @"{rx.replace(chr(34), chr(34) * 2)}"'
        op = "==" if cased else "=~"
        return f'{field} {op} "{_escape_kql_str(sval)}"'

    if target == "lucene":
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return f"{field}:{sval}"
        if "*" in sval or "?" in sval:
            return f"{field}:{_escape_lucene_val(sval, keep_wildcards=True)}"
        return f'{field}:"{_escape_splunk_str(sval)}"'

    # grep
    if "*" in sval or "?" in sval:
        return _sigma_wildcard_to_regex(sval, anchor=False)
    return re.escape(sval)


def _join_expr(items: list[str], op: str, target: str) -> str:
    clean = [it for it in items if it]
    if not clean:
        return ""
    if len(clean) == 1:
        return clean[0]
    if target == "grep":
        return "|".join(clean) if op == "or" else ".*".join(clean)
    joiner = {
        ("splunk", "and"): " AND ",
        ("splunk", "or"): " OR ",
        ("lucene", "and"): " AND ",
        ("lucene", "or"): " OR ",
        ("kql", "and"): " and ",
        ("kql", "or"): " or ",
    }[(target, op)]
    return "(" + joiner.join(clean) + ")"


def _negate_expr(expr: str, target: str) -> str:
    if not expr:
        return ""
    if target in ("splunk", "lucene"):
        return f"NOT ({expr})" if not (expr.startswith("(") and expr.endswith(")")) else f"NOT {expr}"
    if target == "kql":
        return f"not({expr})"
    return f"^(?!.*{expr})"


def _translate_mapping(mapping: dict[str, Any], target: str) -> str:
    parts: list[str] = []
    for raw_key, val in mapping.items():
        key_parts = str(raw_key).split("|")
        field = key_parts[0]
        mods = {m.lower() for m in key_parts[1:] if m}
        if isinstance(val, list):
            list_op = "and" if "all" in mods else "or"
            atoms = [_translate_field_atom(field, mods, item, target) for item in val]
            parts.append(_join_expr(atoms, list_op, target))
        else:
            parts.append(_translate_field_atom(field, mods, val, target))
    return _join_expr(parts, "and", target)


def _translate_selection(sel_value: Any, target: str) -> str:
    if isinstance(sel_value, dict):
        return _translate_mapping(sel_value, target)
    if isinstance(sel_value, list):
        if all(isinstance(x, dict) for x in sel_value):
            return _join_expr([_translate_mapping(d, target) for d in sel_value], "or", target)
        # Keyword list
        atoms: list[str] = []
        for kw in sel_value:
            if isinstance(kw, dict):
                atoms.append(_translate_mapping(kw, target))
            else:
                s = str(kw)
                if target == "splunk":
                    atoms.append(f'"*{_escape_splunk_str(s)}*"')
                elif target == "kql":
                    atoms.append(f'* contains "{_escape_kql_str(s)}"')
                elif target == "lucene":
                    atoms.append(f'"*{_escape_splunk_str(s)}*"')
                else:
                    atoms.append(re.escape(s))
        return _join_expr(atoms, "or", target)
    s = str(sel_value)
    if target == "splunk":
        return f'"*{_escape_splunk_str(s)}*"'
    if target == "kql":
        return f'* contains "{_escape_kql_str(s)}"'
    if target == "lucene":
        return f'"*{_escape_splunk_str(s)}*"'
    return re.escape(s)


def _translate_ast(
    node: Any,
    translated_sels: dict[str, str],
    selection_names: list[str],
    target: str,
    notes: list[str],
) -> str:
    if isinstance(node, IdentNode):
        return translated_sels.get(node.name, "")
    if isinstance(node, NotNode):
        if target == "grep":
            notes.append(
                "Extended grep (-E) does not support negative lookaheads; filter exclusions with 'grep -vE'."
            )
            return ""
        return _negate_expr(
            _translate_ast(node.child, translated_sels, selection_names, target, notes), target
        )
    if isinstance(node, BinOpNode):
        rendered = [
            _translate_ast(item, translated_sels, selection_names, target, notes)
            for item in node.items
        ]
        if target == "grep" and node.op == "and" and len([r for r in rendered if r]) > 1:
            notes.append(
                "Flat grep -E approximates AND with '.*' ordering; pipe multiple 'grep -iE' stages for order-independent matching."
            )
        return _join_expr(rendered, node.op, target)
    if isinstance(node, QuantifierNode):
        matched = _resolve_quantifier_selections(node.target, selection_names)
        rendered = [translated_sels[name] for name in matched if translated_sels.get(name)]
        if node.quantifier in ("any", 1):
            return _join_expr(rendered, "or", target)
        if node.quantifier == "all":
            return _join_expr(rendered, "and", target)
        # N of selection* where N > 1
        k = int(node.quantifier)
        if k >= len(rendered):
            return _join_expr(rendered, "and", target)
        if math.comb(len(rendered), k) <= 20:
            combos = itertools.combinations(rendered, k)
            return _join_expr([_join_expr(list(c), "and", target) for c in combos], "or", target)
        notes.append(
            f"Quantifier '{k} of {node.target}' has >20 combinations; emitted OR union with threshold note."
        )
        return _join_expr(rendered, "or", target)
    return ""


def translate_sigma(rule_input: Any, target: str) -> dict[str, Any]:
    """Translate a validated Sigma rule into Splunk SPL, KQL, Lucene, or extended grep."""
    if not isinstance(target, str) or not target.strip():
        return {"ok": False, "error_code": "INVALID_TARGET", "error_message": "Translation target is required."}
    canonical = TARGET_ALIASES.get(target.strip().lower())
    if canonical is None:
        return {
            "ok": False,
            "error_code": "UNSUPPORTED_TARGET",
            "error_message": f"Unsupported target {target!r}; choose one of: {', '.join(SUPPORTED_TARGETS)}.",
        }

    rule, parse_err = parse_sigma_input(rule_input)
    if parse_err is not None or rule is None:
        err_msg = parse_err or "Could not parse Sigma rule."
        return {
            "ok": False,
            "error_code": "INVALID_SIGMA_RULE",
            "error_message": err_msg,
            "validation_errors": [{"code": "PARSE_ERROR", "message": err_msg}],
        }

    validation = _validate_parsed_sigma(rule)
    if not validation["valid"]:
        first_err = validation["errors"][0]["message"] if validation["errors"] else "Invalid Sigma rule."
        return {
            "ok": False,
            "error_code": "INVALID_SIGMA_RULE",
            "error_message": first_err,
            "validation_errors": validation["errors"],
        }

    detection = rule["detection"]
    selection_names = [k for k in detection.keys() if k not in ("condition", "timeframe")]
    translated_sels = {name: _translate_selection(detection[name], canonical) for name in selection_names}

    cond_raw = detection["condition"]
    cond_list = [cond_raw] if isinstance(cond_raw, str) else list(cond_raw)
    notes: list[str] = []
    queries: list[str] = []

    for cond_expr in cond_list:
        ast, has_pipe = parse_sigma_condition(cond_expr)
        if has_pipe:
            notes.append("Aggregation pipe '|' was omitted from base query translation.")
        expr = _translate_ast(ast, translated_sels, selection_names, canonical, notes)
        if canonical == "kql":
            table = _kql_table_for_logsource(rule.get("logsource") or {})
            queries.append(f"{table}\n| where {expr}")
        else:
            queries.append(expr)

    # Deduplicate notes while preserving order
    unique_notes = list(dict.fromkeys(notes))
    logsource = rule.get("logsource") or {}
    if canonical == "splunk" and logsource:
        ls_bits = [f"{k}={v}" for k, v in logsource.items() if k in ("product", "service", "category")]
        if ls_bits:
            unique_notes.append(f"Scope Splunk index/sourcetype to logsource: {', '.join(ls_bits)}.")

    return {
        "ok": True,
        "target": canonical,
        "title": rule.get("title"),
        "query": queries[0] if len(queries) == 1 else queries,
        "logsource": logsource,
        "selections_translated": translated_sels,
        "notes": unique_notes,
    }


# ===========================================================================
# 5. OFFLINE SIGMA EVENT EVALUATOR
# ===========================================================================

_MISSING = object()


def _lookup_event_field(event: dict[str, Any], field: str) -> Any:
    """Resolve direct, dot-nested, or case-insensitive field lookup in a log event dict."""
    if field in event:
        return event[field]
    # Try dot-path traversal
    if "." in field:
        cur: Any = event
        found = True
        for part in field.split("."):
            if isinstance(cur, dict):
                if part in cur:
                    cur = cur[part]
                else:
                    low = part.lower()
                    matched_key = next((k for k in cur.keys() if str(k).lower() == low), None)
                    if matched_key is not None:
                        cur = cur[matched_key]
                    else:
                        found = False
                        break
            else:
                found = False
                break
        if found:
            return cur
    # Case-insensitive flat fallback
    low_field = field.lower()
    for k, v in event.items():
        if str(k).lower() == low_field:
            return v
    return _MISSING


class _EvalBudgetExceeded(Exception):
    """Internal control-flow signal raised when evaluation exhausts time or timeout budget."""


def _clamp_int(val: Any, default: int, lo: int, hi: int) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        parsed = int(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(parsed, hi))


def _minimal_worker_env() -> dict[str, str]:
    """Return a minimal environment for `_regex_worker.py`, stripping all host secrets."""
    env: dict[str, str] = {"PYTHONUTF8": "1"}
    for key in _SAFE_WORKER_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    return env


def _kill_and_reap_process(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a worker subprocess (and its POSIX process group) and reap it cleanly."""
    if proc.poll() is None:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
        else:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=1.0)
        except Exception:
            pass


def _close_pipe(pipe: Any) -> None:
    if pipe is not None:
        try:
            pipe.close()
        except OSError:
            pass


class _RegexWorkerClient:
    """Lazily spawned, separately terminable stdlib subprocess client for Sigma `|re` matching."""

    def __init__(self) -> None:
        self._proc: subprocess.Popen[bytes] | None = None
        self._resp_q: queue.Queue[bytes | None] | None = None
        self._reader: threading.Thread | None = None

    @staticmethod
    def _reader_loop(stream: Any, out_q: queue.Queue[bytes | None]) -> None:
        try:
            while True:
                line = stream.readline()
                if not line:
                    break
                out_q.put(line)
        except Exception:
            pass
        finally:
            try:
                out_q.put(None)
            except Exception:
                pass

    def _spawn(self) -> bool:
        self._kill_and_cleanup()
        try:
            proc: subprocess.Popen[bytes] = subprocess.Popen(
                [sys.executable, "-I", "-B", str(_WORKER_PATH)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=_minimal_worker_env(),
                close_fds=True,
                start_new_session=(os.name != "nt"),
            )
        except OSError:
            return False

        if proc.stdin is None or proc.stdout is None:
            _kill_and_reap_process(proc)
            _close_pipe(proc.stdin)
            _close_pipe(proc.stdout)
            return False

        resp_q: queue.Queue[bytes | None] = queue.Queue()
        reader = threading.Thread(
            target=self._reader_loop,
            args=(proc.stdout, resp_q),
            daemon=True,
            name="threat-rules-regex-reader",
        )
        reader.start()

        self._proc = proc
        self._resp_q = resp_q
        self._reader = reader
        return True

    def _kill_and_cleanup(self) -> None:
        proc = self._proc
        reader = self._reader
        self._proc = None
        self._resp_q = None
        self._reader = None
        if proc is None:
            return
        _kill_and_reap_process(proc)
        if reader is not None and reader.is_alive():
            reader.join(timeout=0.5)
        _close_pipe(proc.stdin)
        _close_pipe(proc.stdout)

    def search(self, pattern: str, flags: int, text: str, wait_s: float) -> tuple[bool, str]:
        """Run `re.search(pattern, text, flags)` in the isolated worker within `wait_s` seconds.

        Returns `(matched, status)` where `status` is one of:
          - `"ok"`: match completed within timeout
          - `"timeout"`: exceeded `wait_s`; worker has been killed and reaped
          - `"regex_error"`: pattern failed to compile in worker
          - `"worker_error"`: worker could not start or exited unexpectedly
        """
        if wait_s <= 0.0:
            return False, "timeout"

        call_deadline = time.monotonic() + wait_s
        req_bytes = (
            json.dumps(
                {"pattern": pattern, "flags": flags, "text": text},
                ensure_ascii=True,
            )
            + "\n"
        ).encode("ascii")

        for attempt in range(2):
            if self._proc is None or self._proc.poll() is not None:
                if not self._spawn():
                    return False, "worker_error"
            proc = self._proc
            resp_q = self._resp_q
            if proc is None or proc.stdin is None or resp_q is None:
                return False, "worker_error"
            try:
                proc.stdin.write(req_bytes)
                proc.stdin.flush()
                break
            except (BrokenPipeError, OSError):
                self._kill_and_cleanup()
                if attempt == 1:
                    return False, "worker_error"
                if time.monotonic() >= call_deadline:
                    return False, "timeout"

        rem_s = call_deadline - time.monotonic()
        if rem_s <= 0.0:
            self._kill_and_cleanup()
            return False, "timeout"

        assert self._resp_q is not None
        try:
            raw_resp = self._resp_q.get(timeout=rem_s)
        except queue.Empty:
            self._kill_and_cleanup()
            return False, "timeout"

        if raw_resp is None:
            self._kill_and_cleanup()
            return False, "worker_error"

        try:
            resp = json.loads(raw_resp.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, TypeError):
            self._kill_and_cleanup()
            return False, "worker_error"

        if not isinstance(resp, dict):
            self._kill_and_cleanup()
            return False, "worker_error"
        if resp.get("ok") is True:
            return bool(resp.get("matched", False)), "ok"
        return False, "regex_error"

    def close(self) -> None:
        """Gracefully shut down the worker on EOF, force-killing and reaping if needed."""
        proc = self._proc
        reader = self._reader
        self._proc = None
        self._resp_q = None
        self._reader = None
        if proc is None:
            return
        _close_pipe(proc.stdin)
        if proc.poll() is None:
            try:
                proc.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                _kill_and_reap_process(proc)
        else:
            try:
                proc.wait(timeout=0.2)
            except Exception:
                pass
        if reader is not None and reader.is_alive():
            reader.join(timeout=0.5)
        _close_pipe(proc.stdout)


class _EvalContext:
    """Tracks per-evaluation wall-clock budget, regex timeouts, and lazy regex worker."""

    def __init__(
        self,
        *,
        budget_ms: int = DEFAULT_EVAL_BUDGET_MS,
        match_timeout_ms: int = DEFAULT_REGEX_MATCH_TIMEOUT_MS,
    ) -> None:
        self.budget_ms = _clamp_int(
            budget_ms, DEFAULT_EVAL_BUDGET_MS, MIN_EVAL_BUDGET_MS, MAX_EVAL_BUDGET_MS
        )
        raw_match_ms = _clamp_int(
            match_timeout_ms,
            DEFAULT_REGEX_MATCH_TIMEOUT_MS,
            MIN_REGEX_MATCH_TIMEOUT_MS,
            MAX_REGEX_MATCH_TIMEOUT_MS,
        )
        self.match_timeout_ms = min(raw_match_ms, self.budget_ms)
        self.started = time.monotonic()
        self.deadline = self.started + (self.budget_ms / 1000.0)
        self.budget_exceeded = False
        self.budget_reason: str | None = None
        self.regex_timeouts = 0
        self.timed_out_patterns: set[tuple[str, int]] = set()
        self.warnings: list[str] = []
        self._worker = _RegexWorkerClient()

    def elapsed_ms(self) -> float:
        return round((time.monotonic() - self.started) * 1000.0, 2)

    def remaining_s(self) -> float:
        return self.deadline - time.monotonic()

    def check_budget(self) -> None:
        if self.budget_exceeded:
            raise _EvalBudgetExceeded()
        if time.monotonic() >= self.deadline:
            self.budget_exceeded = True
            self.budget_reason = "wall_clock"
            raise _EvalBudgetExceeded()

    def regex_search(self, pattern: str, flags: int, text: str) -> bool:
        self.check_budget()
        safe_flags = flags & (re.IGNORECASE | re.MULTILINE | re.DOTALL)
        key = (pattern, safe_flags)
        if key in self.timed_out_patterns:
            return False

        rem_s = self.remaining_s()
        if rem_s <= 0.0:
            self.budget_exceeded = True
            self.budget_reason = "wall_clock"
            raise _EvalBudgetExceeded()

        wait_s = min(self.match_timeout_ms / 1000.0, rem_s)
        matched, status = self._worker.search(pattern, safe_flags, text, wait_s)
        if status == "ok":
            return matched
        if status == "timeout":
            self.regex_timeouts += 1
            self.timed_out_patterns.add(key)
            eff_ms = max(1, int(round(wait_s * 1000.0)))
            self.warnings.append(
                f"Regex match timed out after {eff_ms} ms for pattern {pattern[:64]!r}; "
                "pattern skipped for remaining events in this evaluation."
            )
            if self.remaining_s() <= 0.0:
                self.budget_exceeded = True
                self.budget_reason = "wall_clock"
                raise _EvalBudgetExceeded()
            if self.regex_timeouts >= MAX_REGEX_TIMEOUTS_PER_EVAL:
                self.budget_exceeded = True
                self.budget_reason = "max_regex_timeouts"
                raise _EvalBudgetExceeded()
            return False
        if status == "worker_error":
            self.warnings.append(
                f"Isolated regex worker exited unexpectedly while evaluating pattern {pattern[:64]!r}."
            )
            return False
        return False

    def close(self) -> None:
        self._worker.close()


def _match_scalar_predicate(
    field_val: Any,
    target: Any,
    mods: set[str],
    _depth: int = 0,
    _ctx: _EvalContext | None = None,
) -> bool:
    if _ctx is not None:
        _ctx.check_budget()
    if _depth > MAX_YAML_DEPTH:
        return False
    if isinstance(field_val, list):
        return any(
            _match_scalar_predicate(elem, target, mods, _depth + 1, _ctx)
            for elem in field_val
        )

    if target is None:
        return field_val is None

    if field_val is None:
        return False

    cased = "cased" in mods

    if "cidr" in mods:
        try:
            ip = ipaddress.ip_address(str(field_val).strip())
            net = ipaddress.ip_network(str(target).strip(), strict=False)
            return ip in net
        except ValueError:
            return False

    for cmp_mod, op in (("gt", ">"), ("gte", ">="), ("lt", "<"), ("lte", "<=")):
        if cmp_mod in mods:
            if isinstance(field_val, bool) or isinstance(target, bool):
                return False
            try:
                lhs = float(field_val)
                rhs = float(target)
            except (TypeError, ValueError):
                return False
            if math.isnan(lhs) or math.isnan(rhs):
                return False
            if op == ">":
                return lhs > rhs
            if op == ">=":
                return lhs >= rhs
            if op == "<":
                return lhs < rhs
            return lhs <= rhs

    s_val = str(field_val)
    s_tgt = str(target)

    if "re" in mods:
        if _check_regex_safety(s_tgt) is not None:
            return False
        flags = 0
        if "i" in mods:
            flags |= re.IGNORECASE
        if "m" in mods:
            flags |= re.MULTILINE
        if "s" in mods:
            flags |= re.DOTALL
        bounded_text = s_val[:MAX_EVENT_FIELD_CHARS]
        if _ctx is not None:
            return _ctx.regex_search(s_tgt, flags, bounded_text)
        standalone_ctx = _EvalContext()
        try:
            return standalone_ctx.regex_search(s_tgt, flags, bounded_text)
        except _EvalBudgetExceeded:
            return False
        finally:
            standalone_ctx.close()

    if "contains" in mods:
        return (s_tgt in s_val) if cased else (s_tgt.lower() in s_val.lower())

    if "startswith" in mods:
        return s_val.startswith(s_tgt) if cased else s_val.lower().startswith(s_tgt.lower())

    if "endswith" in mods:
        return s_val.endswith(s_tgt) if cased else s_val.lower().endswith(s_tgt.lower())

    # Default: exact match or linear-time Sigma wildcard (`*`, `?`)
    if "*" in s_tgt or "?" in s_tgt:
        return _match_sigma_wildcard(s_val[:MAX_EVENT_FIELD_CHARS], s_tgt, cased=cased)

    if isinstance(target, bool) and isinstance(field_val, bool):
        return field_val is target
    if isinstance(target, (int, float)) and not isinstance(target, bool):
        if isinstance(field_val, bool):
            return False
        try:
            lhs = float(field_val)
            rhs = float(target)
            if math.isnan(lhs) or math.isnan(rhs):
                return False
            return lhs == rhs
        except (TypeError, ValueError):
            pass

    return (s_val == s_tgt) if cased else (s_val.lower() == s_tgt.lower())


def _eval_field_predicate(
    event: dict[str, Any],
    raw_key: str,
    expected: Any,
    _ctx: _EvalContext | None = None,
) -> bool:
    if _ctx is not None:
        _ctx.check_budget()
    parts = str(raw_key).split("|")
    field = parts[0]
    mods = {m.lower() for m in parts[1:] if m}
    val = _lookup_event_field(event, field)

    if "exists" in mods:
        exists_now = val is not _MISSING and val is not None
        return exists_now is bool(expected)

    if expected is None:
        return val is _MISSING or val is None

    if val is _MISSING:
        return False

    if isinstance(expected, list):
        if not expected:
            return False
        if "all" in mods:
            return all(_match_scalar_predicate(val, item, mods, 0, _ctx) for item in expected)
        return any(_match_scalar_predicate(val, item, mods, 0, _ctx) for item in expected)

    return _match_scalar_predicate(val, expected, mods, 0, _ctx)


def _flatten_event_strings(
    obj: Any, _depth: int = 0, _out: list[str] | None = None
) -> list[str]:
    if _out is None:
        _out = []
    if _depth > MAX_YAML_DEPTH or len(_out) >= MAX_EVENT_FLATTEN_STRINGS:
        return _out
    if isinstance(obj, dict):
        for v in obj.values():
            if len(_out) >= MAX_EVENT_FLATTEN_STRINGS:
                break
            _flatten_event_strings(v, _depth + 1, _out)
    elif isinstance(obj, list):
        for item in obj:
            if len(_out) >= MAX_EVENT_FLATTEN_STRINGS:
                break
            _flatten_event_strings(item, _depth + 1, _out)
    elif obj is not None:
        _out.append(str(obj)[:MAX_EVENT_FIELD_CHARS])
    return _out


def _eval_selection(
    event: dict[str, Any],
    sel_value: Any,
    _ctx: _EvalContext | None = None,
) -> bool:
    if _ctx is not None:
        _ctx.check_budget()
    if isinstance(sel_value, dict):
        if not sel_value:
            return False
        return all(_eval_field_predicate(event, k, v, _ctx) for k, v in sel_value.items())
    if isinstance(sel_value, list):
        if not sel_value:
            return False
        if all(isinstance(item, dict) for item in sel_value):
            return any(_eval_selection(event, item, _ctx) for item in sel_value)
        haystacks = [s.lower() for s in _flatten_event_strings(event)]
        for item in sel_value:
            if _ctx is not None:
                _ctx.check_budget()
            if isinstance(item, dict):
                if _eval_selection(event, item, _ctx):
                    return True
            else:
                needle = str(item).lower()
                if any(needle in h for h in haystacks):
                    return True
        return False
    # Scalar keyword
    needle = str(sel_value).lower()
    return any(needle in h.lower() for h in _flatten_event_strings(event))


def _eval_ast(node: Any, sel_results: dict[str, bool], selection_names: list[str]) -> bool:
    if isinstance(node, IdentNode):
        return bool(sel_results.get(node.name, False))
    if isinstance(node, NotNode):
        return not _eval_ast(node.child, sel_results, selection_names)
    if isinstance(node, BinOpNode):
        if node.op == "and":
            return all(_eval_ast(item, sel_results, selection_names) for item in node.items)
        return any(_eval_ast(item, sel_results, selection_names) for item in node.items)
    if isinstance(node, QuantifierNode):
        matched = _resolve_quantifier_selections(node.target, selection_names)
        if not matched:
            return False
        hits = sum(1 for name in matched if sel_results.get(name, False))
        if node.quantifier == "all":
            return hits == len(matched)
        if node.quantifier == "any":
            return hits >= 1
        return hits >= int(node.quantifier)
    return False


def _collect_detection_fields(
    detection: dict[str, Any], selection_names: list[str]
) -> list[str]:
    """Collect sorted unique Sigma detection field names across all selections."""
    fields: set[str] = set()
    for sel_name in selection_names:
        sel_val = detection.get(sel_name)
        mappings: list[dict[str, Any]] = []
        if isinstance(sel_val, dict):
            mappings.append(sel_val)
        elif isinstance(sel_val, list):
            for entry in sel_val:
                if isinstance(entry, dict):
                    mappings.append(entry)
        for mapping in mappings:
            for raw_key in mapping.keys():
                field = str(raw_key).split("|")[0]
                if field:
                    fields.add(field)
    return sorted(fields)


def eval_sigma_events(
    rule_input: Any,
    events: Any,
    *,
    max_events: int = DEFAULT_MAX_EVENTS,
    timeout_ms: int = DEFAULT_EVAL_BUDGET_MS,
    match_timeout_ms: int = DEFAULT_REGEX_MATCH_TIMEOUT_MS,
) -> dict[str, Any]:
    """Evaluate a Sigma rule offline against structured JSON log events."""
    if not isinstance(events, list):
        return {
            "ok": False,
            "error_code": "INVALID_EVENTS",
            "error_message": "'events' must be a JSON array of event objects.",
        }

    rule, parse_err = parse_sigma_input(rule_input)
    if parse_err is not None or rule is None:
        err_msg = parse_err or "Could not parse Sigma rule."
        return {
            "ok": False,
            "error_code": "INVALID_SIGMA_RULE",
            "error_message": err_msg,
            "validation_errors": [{"code": "PARSE_ERROR", "message": err_msg}],
        }

    validation = _validate_parsed_sigma(rule)
    if not validation["valid"]:
        first_err = validation["errors"][0]["message"] if validation["errors"] else "Invalid Sigma rule."
        return {
            "ok": False,
            "error_code": "INVALID_SIGMA_RULE",
            "error_message": first_err,
            "validation_errors": validation["errors"],
        }

    detection = rule["detection"]
    selection_names = [k for k in detection.keys() if k not in ("condition", "timeframe")]

    cond_raw = detection["condition"]
    cond_list = [cond_raw] if isinstance(cond_raw, str) else list(cond_raw)
    asts: list[Any] = []
    warnings: list[str] = []
    for cond_expr in cond_list:
        ast, has_pipe = parse_sigma_condition(cond_expr)
        if has_pipe:
            warnings.append("Aggregation pipe '|' is ignored during per-event evaluation.")
        asts.append(ast)

    safe_cap = max(1, min(int(max_events), MAX_EVENTS_CAP))
    total_submitted = len(events)
    truncated = total_submitted > safe_cap
    slice_events = events[:safe_cap]
    if truncated:
        warnings.append(
            f"Submitted {total_submitted} events; truncated evaluation to max_events_per_eval={safe_cap}."
        )

    matched_indices: list[int] = []
    matches: list[dict[str, Any]] = []
    skipped_non_dicts = 0
    evaluated_events = 0
    processed_entries = 0
    detection_fields = _collect_detection_fields(detection, selection_names)
    seen_fields: set[str] = set()

    ctx = _EvalContext(budget_ms=timeout_ms, match_timeout_ms=match_timeout_ms)
    try:
        for idx, ev in enumerate(slice_events):
            try:
                ctx.check_budget()
            except _EvalBudgetExceeded:
                break
            if not isinstance(ev, dict):
                skipped_non_dicts += 1
                processed_entries += 1
                continue
            try:
                sel_results = {
                    name: _eval_selection(ev, detection[name], ctx)
                    for name in selection_names
                }
            except _EvalBudgetExceeded:
                break
            for field in detection_fields:
                if field not in seen_fields and _lookup_event_field(ev, field) is not _MISSING:
                    seen_fields.add(field)
            is_match = any(_eval_ast(ast, sel_results, selection_names) for ast in asts)
            if is_match:
                matched_indices.append(idx)
                matches.append(
                    {
                        "index": idx,
                        "matched_selections": [name for name, hit in sel_results.items() if hit],
                    }
                )
            evaluated_events += 1
            processed_entries += 1
    finally:
        ctx.close()

    skipped_events = len(slice_events) - processed_entries
    unseen_fields = sorted(f for f in detection_fields if f not in seen_fields)

    if skipped_non_dicts:
        warnings.append(f"Skipped {skipped_non_dicts} non-object entry(ies) in events array.")
    warnings.extend(ctx.warnings)
    if ctx.budget_exceeded:
        if ctx.budget_reason == "max_regex_timeouts":
            warnings.append(
                f"Evaluation stopped after {ctx.regex_timeouts} regex timeout(s) "
                f"(limit: {MAX_REGEX_TIMEOUTS_PER_EVAL}); evaluated {evaluated_events} event(s), "
                f"skipped {skipped_events} event(s)."
            )
        else:
            warnings.append(
                f"Total evaluation budget ({ctx.budget_ms} ms) exceeded; "
                f"evaluated {evaluated_events} event(s), skipped {skipped_events} event(s)."
            )

    timed_out = bool(ctx.regex_timeouts > 0 or ctx.budget_exceeded)

    return {
        "ok": True,
        "rule": {
            "title": rule.get("title"),
            "id": rule.get("id"),
            "level": rule.get("level"),
            "status": rule.get("status"),
            "tags": rule.get("tags") or [],
            "logsource": rule.get("logsource") or {},
        },
        "evaluated_count": evaluated_events,
        "evaluated_events": evaluated_events,
        "skipped_events": skipped_events,
        "total_submitted": total_submitted,
        "max_events_per_eval": safe_cap,
        "truncated": truncated,
        "matched_count": len(matched_indices),
        "matched_indices": matched_indices,
        "matches": matches,
        "unseen_fields": unseen_fields,
        "timed_out": timed_out,
        "budget_exceeded": ctx.budget_exceeded,
        "regex_timeouts": ctx.regex_timeouts,
        "budget_ms": ctx.budget_ms,
        "match_timeout_ms": ctx.match_timeout_ms,
        "elapsed_ms": ctx.elapsed_ms(),
        "warnings": warnings,
    }
