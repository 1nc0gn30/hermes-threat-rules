"""Isolated, stdlib-only regex matcher worker for Hermes Threat Rules.

Protocol (line-delimited JSON over stdin/stdout):
  Request:  {"pattern": "<regex>", "flags": <int>, "text": "<haystack>"}\n
  Response: {"ok": true, "matched": <bool>}\n
        or: {"ok": false, "error": "<message>"}\n

Exits cleanly with code 0 on stdin EOF or broken stdout pipe.
Zero network calls, zero file I/O, zero third-party dependencies.
"""

from __future__ import annotations

import json
import re
import sys

_MAX_CACHE = 256
_ALLOWED_FLAGS = re.IGNORECASE | re.MULTILINE | re.DOTALL


def _write_json(payload: dict[str, object]) -> bool:
    try:
        sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
        sys.stdout.flush()
        return True
    except BrokenPipeError:
        return False


def main() -> int:
    cache: dict[tuple[str, int], re.Pattern[str]] = {}
    stdin = sys.stdin

    while True:
        raw_line = stdin.readline()
        if not raw_line:
            break
        line = raw_line.strip()
        if not line:
            continue

        try:
            req = json.loads(line)
        except (ValueError, TypeError):
            if not _write_json({"ok": False, "error": "Invalid JSON request."}):
                return 0
            continue

        if not isinstance(req, dict):
            if not _write_json({"ok": False, "error": "Request must be a JSON object."}):
                return 0
            continue

        pattern = req.get("pattern")
        flags = req.get("flags", 0)
        text = req.get("text")

        if (
            not isinstance(pattern, str)
            or not isinstance(text, str)
            or not isinstance(flags, int)
            or isinstance(flags, bool)
        ):
            if not _write_json({"ok": False, "error": "Invalid request field types."}):
                return 0
            continue

        safe_flags = flags & _ALLOWED_FLAGS
        key = (pattern, safe_flags)
        compiled = cache.get(key)
        if compiled is None:
            try:
                compiled = re.compile(pattern, safe_flags)
            except re.error as exc:
                if not _write_json({"ok": False, "error": str(exc)}):
                    return 0
                continue
            if len(cache) >= _MAX_CACHE:
                cache.pop(next(iter(cache)))
            cache[key] = compiled

        matched = compiled.search(text) is not None
        if not _write_json({"ok": True, "matched": matched}):
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
