"""Tool handlers, opt-in passive IOC observer, and slash command for Hermes Threat Rules."""

from __future__ import annotations

import contextlib
import datetime
import json
import os
import re
import stat
import tempfile
import threading
from pathlib import Path
from typing import Any, Iterator

try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

from . import engine

PLUGIN_NAME = "threat-rules"
PLUGIN_VERSION = "1.2.0"
SELF_TOOLS = frozenset(
    {
        "threat_validate_yara",
        "threat_validate_sigma",
        "threat_sigma_translate",
        "threat_eval_events",
    }
)

_MAX_HOOK_SCAN_CHARS = 4096
_MAX_PREVIEW_CHARS = 160
_MAX_RECENT_MATCHES = 50
_MAX_WATCHLIST_BYTES = 131_072
_MAX_WATCHLIST_KEYWORDS = 500
_MAX_MATCHES_BYTES = 262_144
_MAX_TRACKED_KEYS = 1000
_MAX_REDACT_OBJ_NODES = 500
_MAX_REDACT_OBJ_STR_CHARS = 2048

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

# Fallback redaction regexes applied in addition to Hermes `ctx.redact_text(..., force=True)`.
_FALLBACK_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"-{5}BEGIN [A-Z0-9 ]{1,48}KEY-{5}[\s\S]*?-{5}END [A-Z0-9 ]{1,48}KEY-{5}"),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        # Catch PEM private key headers truncated before the END marker in bounded previews.
        re.compile(r"-{5}BEGIN [A-Z0-9 ]{1,48}KEY-{5}[\s\S]*"),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{12,}"),
        "Bearer [REDACTED]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{8,}\b"),
        "[REDACTED:JWT]",
    ),
    (
        re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test|proj|ant[-_]api\d*)?[-_]?[A-Za-z0-9_\-]{16,}\b"),
        "[REDACTED:TOKEN]",
    ),
    (
        re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
        "[REDACTED:TOKEN]",
    ),
    (
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|glpat|github_pat)[-_][A-Za-z0-9_]{16,}\b"),
        "[REDACTED:TOKEN]",
    ),
    (
        re.compile(r"\b(?:A[K]IA|A[S]IA)[0-9A-Z]{16}\b"),
        "[REDACTED:ACCESS_KEY]",
    ),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd)\s*([:=])\s*(['\"]?)[^\s'\",;]{8,}\3"
        ),
        r"\1\2[REDACTED]",
    ),
    (
        re.compile(r"(?i)(https?://)([^:@/\s]+):([^@/\s]+)@"),
        r"\1[REDACTED]:[REDACTED]@",
    ),
    # Home-path scrubbing across Linux, macOS, and Windows (raw & JSON-escaped).
    (
        re.compile(r"(?<![A-Za-z0-9_])/home/[A-Za-z0-9._-]+"),
        "/home/<user>",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_])/Users/[A-Za-z0-9._-]+"),
        "/Users/<user>",
    ),
    (
        re.compile(r"(?i)\b[A-Z]:\\\\Users\\\\[A-Za-z0-9._-]+"),
        r"C:\\\\Users\\\\<user>",
    ),
    (
        re.compile(r"(?i)\b[A-Z]:\\Users\\[A-Za-z0-9._-]+"),
        r"C:\\Users\\<user>",
    ),
)

_STATE_LOCK = threading.Lock()
_bound_ctx: Any = None


def _empty_hook_stats() -> dict[str, int]:
    return {
        "calls_total": 0,
        "calls_scanned": 0,
        "calls_skipped_disabled": 0,
        "calls_skipped_self": 0,
        "matches_recorded": 0,
    }


_hook_stats: dict[str, int] = _empty_hook_stats()


def _snapshot_hook_stats() -> dict[str, int]:
    with _STATE_LOCK:
        return dict(_hook_stats)


def bind_ctx(ctx: Any) -> None:
    """Bind the active PluginContext for config and redaction helpers."""
    global _bound_ctx
    with _STATE_LOCK:
        _bound_ctx = ctx


def unbind_ctx() -> None:
    """Release the bound PluginContext and reset session hook counters on plugin unload."""
    global _bound_ctx
    with _STATE_LOCK:
        _bound_ctx = None
        _hook_stats.clear()
        _hook_stats.update(_empty_hook_stats())


def _get_config(key: str, default: Any) -> Any:
    ctx = _bound_ctx
    if ctx is not None and hasattr(ctx, "get_config"):
        try:
            val = ctx.get_config(key, default)
            return default if val is None else val
        except Exception:
            return default
    return default


def _get_max_events_config() -> int:
    raw = _get_config("max_events_per_eval", engine.DEFAULT_MAX_EVENTS)
    try:
        if isinstance(raw, bool):
            return engine.DEFAULT_MAX_EVENTS
        val = int(raw)
        return max(1, min(val, engine.MAX_EVENTS_CAP))
    except (TypeError, ValueError):
        return engine.DEFAULT_MAX_EVENTS


def _coerce_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off", ""):
            return False
    return default


def _is_passive_watch_enabled() -> bool:
    return _coerce_bool(_get_config("passive_ioc_watch", False), default=False)


def redact_text(text: str) -> str:
    """Redact credentials & home paths using `ctx.redact_text(force=True)` plus stdlib fallbacks."""
    if not isinstance(text, str) or not text:
        return ""
    cleaned = text.replace("\x00", "")
    ctx = _bound_ctx
    if ctx is not None and hasattr(ctx, "redact_text"):
        try:
            cleaned = str(ctx.redact_text(cleaned, force=True))
        except Exception:
            pass
    for pattern, repl in _FALLBACK_REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


def _sanitize_preview(text: str, max_chars: int) -> str:
    """Redact secrets/paths and strip ANSI escapes & control chars for persisted previews."""
    cleaned = redact_text(text)
    cleaned = _ANSI_ESCAPE_RE.sub("", cleaned)
    cleaned = _CONTROL_CHAR_RE.sub(" ", cleaned)
    return cleaned[:max_chars]


def _redact_obj(
    obj: Any, depth: int = 0, _budget: list[int] | None = None
) -> Any:
    if _budget is None:
        _budget = [0]
    _budget[0] += 1
    if depth > 12 or _budget[0] > _MAX_REDACT_OBJ_NODES:
        return "[truncated]"
    if isinstance(obj, str):
        return redact_text(obj[:_MAX_REDACT_OBJ_STR_CHARS])
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if _budget[0] > _MAX_REDACT_OBJ_NODES:
                out["_truncated"] = True
                break
            out[redact_text(str(k)[:128])] = _redact_obj(v, depth + 1, _budget)
        return out
    if isinstance(obj, list):
        out_list: list[Any] = []
        for item in obj:
            if _budget[0] > _MAX_REDACT_OBJ_NODES:
                out_list.append("[truncated]")
                break
            out_list.append(_redact_obj(item, depth + 1, _budget))
        return out_list
    return obj


def _bounded_preview_str(obj: Any, max_chars: int, depth: int = 0) -> str:
    """Serialize arbitrary tool args/results incrementally without materializing huge payloads."""
    if max_chars <= 0:
        return ""
    if depth > 6:
        return "[...]"
    if isinstance(obj, str):
        return obj[:max_chars]
    if obj is None or isinstance(obj, (bool, int, float)):
        return str(obj)[:max_chars]
    if isinstance(obj, dict):
        pieces: list[str] = ["{"]
        used = 1
        first = True
        for k, v in obj.items():
            if used >= max_chars:
                break
            sep = "" if first else ", "
            first = False
            k_str = str(k)[:128]
            rem = max_chars - used - len(sep) - len(k_str) - 4
            if rem <= 0:
                break
            v_str = _bounded_preview_str(v, rem, depth + 1)
            chunk = f"{sep}{k_str}: {v_str}"
            pieces.append(chunk)
            used += len(chunk)
        pieces.append("}")
        return "".join(pieces)[:max_chars]
    if isinstance(obj, (list, tuple)):
        pieces = ["["]
        used = 1
        first = True
        for item in obj:
            if used >= max_chars:
                break
            sep = "" if first else ", "
            first = False
            rem = max_chars - used - len(sep) - 2
            if rem <= 0:
                break
            chunk = sep + _bounded_preview_str(item, rem, depth + 1)
            pieces.append(chunk)
            used += len(chunk)
        pieces.append("]")
        return "".join(pieces)[:max_chars]
    return str(obj)[:max_chars]


def _get_hermes_home() -> Path:
    try:
        from hermes_constants import get_hermes_home

        return Path(get_hermes_home())
    except ImportError:
        env_home = os.environ.get("HERMES_HOME")
        return Path(env_home) if env_home else (Path.home() / ".hermes")


def _assert_no_data_dir_symlinks(base_home: Path) -> tuple[Path, Path]:
    """Refuse symlinks on `plugin-data` and `plugin-data/threat-rules`."""
    plugin_data_dir = base_home / "plugin-data"
    target = plugin_data_dir / PLUGIN_NAME
    if plugin_data_dir.is_symlink():
        raise PermissionError("Refusing to follow symlink for plugin-data directory.")
    if plugin_data_dir.exists() and not plugin_data_dir.is_dir():
        raise PermissionError("plugin-data path is not a directory.")
    if target.is_symlink():
        raise PermissionError(f"Refusing to follow symlink for plugin-data/{PLUGIN_NAME}.")
    if target.exists() and not target.is_dir():
        raise PermissionError(f"plugin-data/{PLUGIN_NAME} path is not a directory.")
    return plugin_data_dir, target


def _resolve_data_dir(create: bool = False) -> Path:
    """Resolve `<HERMES_HOME>/plugin-data/threat-rules/` dynamically per call with symlink refusal."""
    base_home = _get_hermes_home()
    plugin_data_dir, target = _assert_no_data_dir_symlinks(base_home)
    if not create:
        return target

    try:
        from hermes_constants import mkdir_under_hermes_home

        created = Path(mkdir_under_hermes_home(target))
    except ImportError:
        plugin_data_dir.mkdir(parents=True, exist_ok=True)
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(target, 0o700)
        except OSError:
            pass
        created = target

    _assert_no_data_dir_symlinks(base_home)
    return created


def _safe_read_file_bytes(path: Path, max_bytes: int) -> bytes | None:
    """Read a regular non-symlink file safely using `O_NOFOLLOW` and size capping."""
    if path.is_symlink():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > max_bytes:
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None
        return data
    except OSError:
        return None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass


@contextlib.contextmanager
def _state_file_lock(data_dir: Path) -> Iterator[None]:
    """Acquire an advisory POSIX file lock on `<data_dir>/.matches.lock` (symlink-safe)."""
    if _fcntl is None:
        yield
        return
    lock_path = data_dir / ".matches.lock"
    if lock_path.is_symlink():
        raise PermissionError("Refusing to follow symlink for state lock file.")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("State lock path is not a regular file.")
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        _fcntl.flock(fd, _fcntl.LOCK_EX)
        try:
            yield
        finally:
            try:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _load_watchlist_keywords() -> list[tuple[str, str]]:
    """Load `(label, keyword)` pairs from `<HERMES_HOME>/plugin-data/threat-rules/watchlist.json`."""
    try:
        data_dir = _resolve_data_dir(create=False)
    except (OSError, PermissionError):
        return []
    path = data_dir / "watchlist.json"
    raw_bytes = _safe_read_file_bytes(path, _MAX_WATCHLIST_BYTES)
    if raw_bytes is None:
        return []
    try:
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError):
        return []

    entries: list[Any] = []
    if isinstance(raw, list):
        entries = raw
    elif isinstance(raw, dict):
        if isinstance(raw.get("keywords"), list):
            entries.extend(raw["keywords"])
        if isinstance(raw.get("rules"), list):
            entries.extend(raw["rules"])

    result: list[tuple[str, str]] = []
    seen: set[str] = set()
    for item in entries:
        if len(result) >= _MAX_WATCHLIST_KEYWORDS:
            break
        label = ""
        kw = ""
        if isinstance(item, str):
            kw = _CONTROL_CHAR_RE.sub("", item).strip()
            label = kw
        elif isinstance(item, dict):
            raw_kw = item.get("keyword") or item.get("pattern") or item.get("value")
            if isinstance(raw_kw, str):
                kw = _CONTROL_CHAR_RE.sub("", raw_kw).strip()
                raw_name = item.get("name") or item.get("id") or kw
                label = _CONTROL_CHAR_RE.sub("", str(raw_name)).strip() or kw
        if kw and kw.lower() not in seen:
            seen.add(kw.lower())
            result.append((_sanitize_preview(label, 64), kw[:128]))
    return result


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _load_matches_state(data_dir: Path | None = None) -> dict[str, Any]:
    default: dict[str, Any] = {
        "total_matches": 0,
        "by_keyword": {},
        "by_tool": {},
        "last_match_at": None,
        "recent": [],
    }
    if data_dir is None:
        try:
            data_dir = _resolve_data_dir(create=False)
        except (OSError, PermissionError):
            return default
    path = data_dir / "matches.json"
    raw_bytes = _safe_read_file_bytes(path, _MAX_MATCHES_BYTES)
    if raw_bytes is None:
        return default
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            return default
        raw_by_kw = data.get("by_keyword")
        by_kw = (
            {str(k)[:64]: _safe_int(v, 0) for k, v in list(raw_by_kw.items())[:_MAX_TRACKED_KEYS]}
            if isinstance(raw_by_kw, dict)
            else {}
        )
        raw_by_tool = data.get("by_tool")
        by_tool = (
            {str(k)[:128]: _safe_int(v, 0) for k, v in list(raw_by_tool.items())[:_MAX_TRACKED_KEYS]}
            if isinstance(raw_by_tool, dict)
            else {}
        )
        raw_recent = data.get("recent")
        recent = list(raw_recent[-_MAX_RECENT_MATCHES:]) if isinstance(raw_recent, list) else []
        return {
            "total_matches": _safe_int(data.get("total_matches"), 0),
            "by_keyword": by_kw,
            "by_tool": by_tool,
            "last_match_at": data.get("last_match_at") if isinstance(data.get("last_match_at"), str) else None,
            "recent": recent,
        }
    except (UnicodeDecodeError, ValueError, TypeError):
        return default


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    base_home = _get_hermes_home()
    _assert_no_data_dir_symlinks(base_home)
    if path.is_symlink():
        raise PermissionError(f"Refusing to overwrite symlink state file: {path.name}")
    try:
        st = os.lstat(str(path))
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Refusing to overwrite non-regular state file: {path.name}")
    except FileNotFoundError:
        pass

    serialized = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.flush()
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _ok_json(payload: dict[str, Any]) -> str:
    return json.dumps({"ok": True, **payload}, ensure_ascii=False)


def _err_json(code: str, message: str, **extra: Any) -> str:
    err: dict[str, Any] = {"code": code, "message": redact_text(str(message))}
    if extra:
        err.update(extra)
    return json.dumps({"ok": False, "error": err}, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Tool Handlers
# ---------------------------------------------------------------------------


def validate_yara_tool(args: dict[str, Any], **kwargs: Any) -> str:
    """Tool handler for `threat_validate_yara`."""
    try:
        if not isinstance(args, dict):
            return _err_json("INVALID_ARGUMENTS", "Tool arguments must be a JSON object.")
        rule = args.get("rule")
        if not isinstance(rule, str) or not rule.strip():
            return _err_json("MISSING_RULE", "Parameter 'rule' must be a non-empty YARA rule string.")
        result = engine.validate_yara(rule)
        return _ok_json(result)
    except Exception as exc:
        return _err_json("INTERNAL_ERROR", f"Unexpected YARA validation error: {exc}")


def validate_sigma_tool(args: dict[str, Any], **kwargs: Any) -> str:
    """Tool handler for `threat_validate_sigma`."""
    try:
        if not isinstance(args, dict):
            return _err_json("INVALID_ARGUMENTS", "Tool arguments must be a JSON object.")
        if "rule" not in args or args.get("rule") is None:
            return _err_json("MISSING_RULE", "Parameter 'rule' (YAML string or JSON object) is required.")
        result = engine.validate_sigma(args["rule"])
        return _ok_json(result)
    except Exception as exc:
        return _err_json("INTERNAL_ERROR", f"Unexpected Sigma validation error: {exc}")


def sigma_translate_tool(args: dict[str, Any], **kwargs: Any) -> str:
    """Tool handler for `threat_sigma_translate`."""
    try:
        if not isinstance(args, dict):
            return _err_json("INVALID_ARGUMENTS", "Tool arguments must be a JSON object.")
        if "rule" not in args or args.get("rule") is None:
            return _err_json("MISSING_RULE", "Parameter 'rule' (YAML string or JSON object) is required.")
        target = args.get("target")
        if not isinstance(target, str) or not target.strip():
            return _err_json(
                "MISSING_TARGET",
                f"Parameter 'target' is required ({', '.join(engine.SUPPORTED_TARGETS)}).",
            )
        translated = engine.translate_sigma(args["rule"], target)
        if not translated.get("ok"):
            extra: dict[str, Any] = {}
            if "validation_errors" in translated:
                extra["validation_errors"] = translated["validation_errors"]
            return _err_json(
                translated.get("error_code", "TRANSLATION_FAILED"),
                translated.get("error_message", "Failed to translate Sigma rule."),
                **extra,
            )
        translated_payload = {k: v for k, v in translated.items() if k != "ok"}
        return _ok_json(translated_payload)
    except Exception as exc:
        return _err_json("INTERNAL_ERROR", f"Unexpected Sigma translation error: {exc}")


def eval_events_tool(args: dict[str, Any], **kwargs: Any) -> str:
    """Tool handler for `threat_eval_events`."""
    try:
        if not isinstance(args, dict):
            return _err_json("INVALID_ARGUMENTS", "Tool arguments must be a JSON object.")
        if "rule" not in args or args.get("rule") is None:
            return _err_json("MISSING_RULE", "Parameter 'rule' (YAML string or JSON object) is required.")
        events = args.get("events")
        if not isinstance(events, list):
            return _err_json("INVALID_EVENTS", "Parameter 'events' must be an array of JSON event objects.")
        include_events = _coerce_bool(args.get("include_events", False), default=False)
        max_events = _get_max_events_config()
        timeout_ms = engine._clamp_int(
            args.get("timeout_ms"),
            engine.DEFAULT_EVAL_BUDGET_MS,
            engine.MIN_EVAL_BUDGET_MS,
            engine.MAX_EVAL_BUDGET_MS,
        )
        match_timeout_ms = engine._clamp_int(
            args.get("match_timeout_ms"),
            engine.DEFAULT_REGEX_MATCH_TIMEOUT_MS,
            engine.MIN_REGEX_MATCH_TIMEOUT_MS,
            engine.MAX_REGEX_MATCH_TIMEOUT_MS,
        )

        evaluated = engine.eval_sigma_events(
            args["rule"],
            events,
            max_events=max_events,
            timeout_ms=timeout_ms,
            match_timeout_ms=match_timeout_ms,
        )
        if not evaluated.get("ok"):
            extra: dict[str, Any] = {}
            if "validation_errors" in evaluated:
                extra["validation_errors"] = evaluated["validation_errors"]
            return _err_json(
                evaluated.get("error_code", "EVALUATION_FAILED"),
                evaluated.get("error_message", "Failed to evaluate Sigma rule against events."),
                **extra,
            )

        if include_events:
            for match in evaluated.get("matches", []):
                idx = match.get("index")
                if isinstance(idx, int) and 0 <= idx < len(events):
                    match["event"] = _redact_obj(events[idx])

        payload = {k: v for k, v in evaluated.items() if k != "ok"}
        return _ok_json(payload)
    except Exception as exc:
        return _err_json("INTERNAL_ERROR", f"Unexpected Sigma evaluation error: {exc}")


# ---------------------------------------------------------------------------
# Passive Opt-In post_tool_call Hook
# ---------------------------------------------------------------------------


def on_post_tool_call(
    tool_name: str = "",
    args: Any = None,
    result: Any = None,
    **kwargs: Any,
) -> None:
    """Opt-in passive IOC keyword observer. Never blocks, never mutates tool results."""
    try:
        if not _is_passive_watch_enabled():
            with _STATE_LOCK:
                _hook_stats["calls_total"] += 1
                _hook_stats["calls_skipped_disabled"] += 1
            return None
        clean_tool = _CONTROL_CHAR_RE.sub("", str(tool_name or "")).strip()[:128]
        if not clean_tool or clean_tool in SELF_TOOLS:
            with _STATE_LOCK:
                _hook_stats["calls_total"] += 1
                _hook_stats["calls_skipped_self"] += 1
            return None

        watchlist = _load_watchlist_keywords()
        if not watchlist:
            with _STATE_LOCK:
                _hook_stats["calls_total"] += 1
            return None

        with _STATE_LOCK:
            _hook_stats["calls_total"] += 1
            _hook_stats["calls_scanned"] += 1

        # Assemble bounded preview without materializing large args/results,
        # and redact BEFORE keyword check or persistence.
        half_budget = _MAX_HOOK_SCAN_CHARS // 2
        parts = [f"tool={clean_tool}"]
        if args is not None:
            parts.append(_bounded_preview_str(args, half_budget))
        if result is not None:
            parts.append(_bounded_preview_str(result, half_budget))

        redacted_blob = redact_text(" | ".join(parts))[:_MAX_HOOK_SCAN_CHARS]
        haystack = redacted_blob.lower()

        matched_labels: list[str] = []
        for label, kw in watchlist:
            if kw.lower() in haystack:
                matched_labels.append(label)

        if not matched_labels:
            return None

        data_dir = _resolve_data_dir(create=True)
        matches_path = data_dir / "matches.json"
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        preview = _sanitize_preview(redacted_blob, _MAX_PREVIEW_CHARS)

        with _STATE_LOCK, _state_file_lock(data_dir):
            state = _load_matches_state(data_dir)
            state["total_matches"] = _safe_int(state.get("total_matches"), 0) + len(matched_labels)
            by_kw = state["by_keyword"]
            for label in matched_labels:
                if label in by_kw or len(by_kw) < _MAX_TRACKED_KEYS:
                    by_kw[label] = _safe_int(by_kw.get(label), 0) + 1
            by_tool = state["by_tool"]
            if clean_tool in by_tool or len(by_tool) < _MAX_TRACKED_KEYS:
                by_tool[clean_tool] = _safe_int(by_tool.get(clean_tool), 0) + 1
            state["last_match_at"] = now_iso

            recent = list(state.get("recent") or [])
            recent.append(
                {
                    "timestamp": now_iso,
                    "tool": clean_tool,
                    "matched_keywords": matched_labels,
                    "preview": preview,
                }
            )
            state["recent"] = recent[-_MAX_RECENT_MATCHES:]
            _atomic_write_json(matches_path, state)
            _hook_stats["matches_recorded"] += len(matched_labels)
        return None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Slash Command (`/threat-rules`)
# ---------------------------------------------------------------------------


def handle_slash_command(raw_args: Any = "", **kwargs: Any) -> str:
    """In-session `/threat-rules [status | stats | targets | help]` slash command handler."""
    raw_text = str(raw_args or "").strip()
    sub = raw_text.lower().split()[0] if raw_text else "status"

    if sub == "stats":
        watch_on = _is_passive_watch_enabled()
        max_events = _get_max_events_config()
        watchlist = _load_watchlist_keywords()
        matches = _load_matches_state()
        hook_stats = _snapshot_hook_stats()
        try:
            _resolve_data_dir(create=False)
            data_dir_status = "ready (read-only; no files created)"
        except (OSError, PermissionError):
            data_dir_status = "unavailable (unsafe symlink path)"
        targets_line = ", ".join(engine.SUPPORTED_TARGETS)
        yara_modules_count = len(engine.YARA_STANDARD_MODULES)
        sigma_mods_count = len(engine.SIGMA_MODIFIERS)
        last_match = matches["last_match_at"] or "none"
        return "\n".join(
            [
                f"Hermes Threat Rules v{PLUGIN_VERSION} — Stats & Capabilities",
                f"  • SIEM targets ({len(engine.SUPPORTED_TARGETS)}): {targets_line}",
                (
                    "  • YARA / YARA-X lints: structural sections, hex/jump/regex syntax, "
                    "ReDoS risk, <4-byte strings, duplicate string modifiers, reserved-keyword "
                    f"rule names, {yara_modules_count} standard modules"
                ),
                (
                    "  • Sigma lints & eval: schema/UUID/level/status, MITRE ATT&CK tactic/technique "
                    f"extraction, {sigma_mods_count} field modifiers, static ReDoS guard + "
                    "isolated timeout regex worker, YAML alias bomb guard, unseen_fields coverage reporting"
                ),
                (
                    f"  • Evaluation bounds: max_rule_bytes={engine.MAX_RULE_BYTES}, "
                    f"max_events_per_eval={max_events} (cap {engine.MAX_EVENTS_CAP}), "
                    f"condition_depth_cap={engine.MAX_CONDITION_DEPTH}, "
                    f"eval_budget_ms={engine.DEFAULT_EVAL_BUDGET_MS} "
                    f"({engine.MIN_EVAL_BUDGET_MS}..{engine.MAX_EVAL_BUDGET_MS}), "
                    f"regex_match_timeout_ms={engine.DEFAULT_REGEX_MATCH_TIMEOUT_MS} "
                    f"({engine.MIN_REGEX_MATCH_TIMEOUT_MS}..{engine.MAX_REGEX_MATCH_TIMEOUT_MS})"
                ),
                f"  • Passive IOC watch (post_tool_call): {'enabled' if watch_on else 'disabled (opt-in)'}",
                (
                    f"  • Session hook counters: calls={hook_stats['calls_total']}, "
                    f"scanned={hook_stats['calls_scanned']}, "
                    f"skipped_disabled={hook_stats['calls_skipped_disabled']}, "
                    f"skipped_self={hook_stats['calls_skipped_self']}, "
                    f"matches_recorded={hook_stats['matches_recorded']}"
                ),
                (
                    f"  • Persisted local counters: total_matches={matches['total_matches']}, "
                    f"tracked_keywords={len(matches['by_keyword'])}/{_MAX_TRACKED_KEYS}, "
                    f"tracked_tools={len(matches['by_tool'])}/{_MAX_TRACKED_KEYS}, "
                    f"recent={len(matches['recent'])}/{_MAX_RECENT_MATCHES}, "
                    f"watchlist={len(watchlist)}/{_MAX_WATCHLIST_KEYWORDS}, "
                    f"last_match_at={last_match}"
                ),
                f"  • Local data store: {data_dir_status}",
            ]
        )

    if sub == "targets":
        return "\n".join(
            [
                "Hermes Threat Rules — Supported SIEM Translation Targets:",
                "  • splunk  — Splunk SPL search predicates (aliases: spl)",
                "  • kql     — Microsoft Sentinel / Defender KQL (aliases: sentinel, defender)",
                "  • lucene  — Elastic / OpenSearch Lucene query string (aliases: elastic, opensearch)",
                "  • grep    — Extended regular expression summary (aliases: egrep)",
                "",
                "Supported Sigma field modifiers:",
                "  |contains, |startswith, |endswith, |all, |re, |cased, |exists, |cidr, |gt, |gte, |lt, |lte",
            ]
        )

    if sub == "help":
        return "\n".join(
            [
                f"Hermes Threat Rules v{PLUGIN_VERSION} — Offline YARA/YARA-X & Sigma Toolkit",
                "",
                "Tools (toolset: threat_rules):",
                "  • threat_validate_yara   — Lint & structurally validate a YARA / YARA-X rule",
                "  • threat_validate_sigma  — Validate a Sigma rule (YAML or JSON)",
                "  • threat_sigma_translate — Translate Sigma to splunk, kql, lucene, or grep",
                "  • threat_eval_events     — Evaluate Sigma rules offline against JSON log events",
                "",
                "Slash command usage:",
                "  /threat-rules status   — Show config, watchlist count, and passive match counts",
                "  /threat-rules stats    — Show SIEM targets, YARA-X/Sigma lint capabilities, and hook counters",
                "  /threat-rules targets  — List SIEM translation targets and Sigma modifiers",
                "  /threat-rules help     — Show this help message",
                "",
                "Configuration keys (plugins.entries.threat-rules.settings):",
                "  • passive_ioc_watch (bool, default: false)",
                "  • max_events_per_eval (int, default: 500, range: 1..5000)",
            ]
        )

    if sub == "status":
        watch_on = _is_passive_watch_enabled()
        max_events = _get_max_events_config()
        watchlist = _load_watchlist_keywords()
        matches = _load_matches_state()
        try:
            data_dir_label = str(_resolve_data_dir(create=False))
        except (OSError, PermissionError):
            data_dir_label = "[unavailable: unsafe symlink path]"
        return "\n".join(
            [
                f"Hermes Threat Rules v{PLUGIN_VERSION}",
                f"  • Passive IOC watch (post_tool_call): {'enabled' if watch_on else 'disabled (opt-in)'}",
                f"  • max_events_per_eval: {max_events}",
                f"  • Watchlist keywords loaded: {len(watchlist)}",
                f"  • Recorded passive matches: {matches['total_matches']}",
                f"  • Local data directory: {data_dir_label}",
            ]
        )

    return (
        f"Unknown subcommand {sub!r}. Usage: /threat-rules [status | stats | targets | help]"
    )
