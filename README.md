# Hermes Threat Rules (`threat-rules`)

Offline YARA/YARA-X and Sigma threat detection rule authoring, structural validation, deterministic SIEM query translation, and local JSON log event testing for Hermes Agent.

Zero third-party Python dependencies (Python 3.10+ standard library only).

## Install

```bash
hermes plugins install https://github.com/1nc0gn30/hermes-threat-rules
```

Or install locally from a cloned checkout:

```bash
hermes plugins install /path/to/hermes-threat-rules
```

## Tools (`toolset: threat_rules`)

| Tool | Description |
|---|---|
| `threat_validate_yara` | Structurally validate and lint YARA / YARA-X rules (headers, modifiers, tags, balanced braces, `meta:`, `strings:`, `condition:`, hex byte patterns & jump bounds, regex syntax & ReDoS risk warnings, undefined/unused string references, `<4`-byte and unbounded `.*` performance lints). |
| `threat_validate_sigma` | Validate Sigma rules (YAML string or JSON object) for required fields (`title`, `logsource`, `detection.condition`), UUID `id`, `status`, `level`, MITRE ATT&CK `tags`, condition selection references & depth bounds, `|cidr`/`|gt`/`|exists` typing, and ReDoS-safe `|re` regexes. |
| `threat_sigma_translate` | Deterministically translate a Sigma rule offline into `splunk` (SPL, including `cidrmatch`), `kql` (Microsoft Sentinel/Defender KQL, including `ipv4_is_in_range`/`ipv6_is_in_range`), `lucene` (Elastic/OpenSearch), or `grep` (extended regex summary). |
| `threat_eval_events` | Evaluate a Sigma rule offline against an array of structured JSON log event objects with full boolean logic (`and`, `or`, `not`, parentheses, `1 of selection*`, `all of them`) and field modifiers (`|contains`, `|startswith`, `|endswith`, `|all`, `|re`, `|cased`, `|exists`, `|cidr`, `|gt`/`|gte`/`|lt`/`|lte`). |

## Hook (`provides_hooks`)

- **`post_tool_call`** (strictly opt-in; disabled by default):
  - Controlled by `passive_ioc_watch: false` (default).
  - When explicitly enabled by the user, reads local keywords from `<HERMES_HOME>/plugin-data/threat-rules/watchlist.json`, checks redacted tool-call previews (skipping its own tools), and updates compact local match counts in `<HERMES_HOME>/plugin-data/threat-rules/matches.json`.
  - Purely observational: never blocks execution, never mutates tool results, and never stores raw secrets.

## Slash Command

- `/threat-rules status` — Display version, `passive_ioc_watch` state, `max_events_per_eval`, loaded watchlist count, and local match count.
- `/threat-rules targets` — List supported SIEM translation targets and Sigma field modifiers.
- `/threat-rules help` — Show tool, command, and configuration summary.

## Configuration

Configure under `plugins.entries.threat-rules.settings` in Hermes user configuration:

| Key | Type | Default | Description |
|---|---|---|---|
| `passive_ioc_watch` | `boolean` | `false` | Enable opt-in passive `post_tool_call` keyword observer against `<HERMES_HOME>/plugin-data/threat-rules/watchlist.json`. |
| `max_events_per_eval` | `integer` | `500` | Maximum number of log events evaluated per `threat_eval_events` call (`1`–`5000`). |

Example local watchlist file at `<HERMES_HOME>/plugin-data/threat-rules/watchlist.json`:

```json
{
  "keywords": [
    "vssadmin delete shadows",
    "mimikatz"
  ]
}
```

## Examples

### Validate a YARA rule

```json
{
  "rule": "rule Detect_ShadowCopy_Delete : ransomware {\n  meta:\n    author = \"analyst\"\n    description = \"Detects shadow copy deletion command\"\n  strings:\n    $cmd = \"vssadmin delete shadows\" nocase ascii\n    $mz = { 4D 5A 90 00 ?? [1-4] 50 45 }\n  condition:\n    $mz and $cmd\n}"
}
```

### Translate a Sigma rule to Splunk SPL or KQL

```json
{
  "target": "kql",
  "rule": "title: Suspicious Encoded PowerShell\nid: 7a8b9c0d-1234-4abc-9def-0123456789ab\nstatus: test\nlevel: high\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\\\powershell.exe'\n    CommandLine|contains|all:\n      - '-enc'\n      - 'bypass'\n  condition: selection\ntags:\n  - attack.execution\n  - attack.t1059.001\n"
}
```

### Evaluate Sigma rules against JSON log events

```json
{
  "rule": {
    "title": "Shadow Copy Deletion",
    "logsource": {"category": "process_creation", "product": "windows"},
    "detection": {
      "selection": {
        "Image|endswith": "\\vssadmin.exe",
        "CommandLine|contains|all": ["delete", "shadows"]
      },
      "filter_admin": {
        "User|startswith": "NT AUTHORITY\\SYSTEM"
      },
      "condition": "selection and not filter_admin"
    }
  },
  "events": [
    {"Image": "C:\\Windows\\System32\\vssadmin.exe", "CommandLine": "vssadmin delete shadows /all", "User": "CORP\\jdoe"},
    {"Image": "C:\\Windows\\System32\\vssadmin.exe", "CommandLine": "vssadmin delete shadows /all", "User": "NT AUTHORITY\\SYSTEM"}
  ]
}
```

## Error Codes

All tool handlers return a JSON envelope (`{"ok": true, ...}` or `{"ok": false, "error": {"code": "...", "message": "..."}}`) and never raise uncaught exceptions.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENTS` | Tool arguments were missing or not a JSON object. |
| `MISSING_RULE` | Required `rule` parameter was missing or empty. |
| `MISSING_TARGET` / `UNSUPPORTED_TARGET` | Missing or unsupported SIEM translation dialect. |
| `INVALID_SIGMA_RULE` | Sigma rule failed schema, tag, or condition validation prior to translation/evaluation. |
| `INVALID_EVENTS` | `events` parameter was not a JSON array of event objects. |
| `INTERNAL_ERROR` | Unexpected failure caught safely inside the tool boundary. |

## Disclosures (NousResearch Rule 13)

- **Network access:** None. All YARA/Sigma parsing, linting, translation, and event evaluation run strictly offline.
- **Registered hooks & default mode:** Registers `post_tool_call` (declared in `plugin.yaml`), **disabled by default** (`passive_ioc_watch: false`). When opted in by the user, it inspects bounded previews of external tool calls (skipping this plugin's own 4 tools), redacts credentials and home paths prior to matching or persistence, and never blocks or mutates tool results.
- **Credentials & secrets:** Never reads `.env`, `auth.json`, or external credential stores (`requires_env: []`). Redacts sensitive tokens (via Hermes `ctx.redact_text(text, force=True)` plus stdlib fallbacks for PEM keys including truncated headers, Bearer/JWT/API tokens, URL credentials, and Linux/macOS/Windows home directory paths) before keyword matching, persistence, error responses, or optional `include_events` snapshots.
- **Filesystem reads & writes:** Zero filesystem writes during normal tool usage. When opt-in `passive_ioc_watch` is enabled:
  - Reads `<HERMES_HOME>/plugin-data/threat-rules/watchlist.json` (max 128 KiB, up to 500 keywords, `O_NOFOLLOW`).
  - On a keyword match, updates `<HERMES_HOME>/plugin-data/threat-rules/matches.json` via atomic temporary-file replacement (`0o600` permissions) coordinated with an in-process lock and POSIX advisory lock file `<HERMES_HOME>/plugin-data/threat-rules/.matches.lock` (`0o600`).
  - Refuses symlinks on `plugin-data`, `plugin-data/threat-rules`, and all state files before reading or writing. Never writes into the plugin installation directory.
- **Adversarial & DoS bounds:** Enforces input byte limits (256 KiB), YAML anchor/alias/merge-key rejection (blocking YAML alias expansion bombs), nesting/node caps, Sigma condition parenthesis/`not` depth caps (`32`), static ReDoS rejection on Sigma `|re` patterns, linear-time wildcard matching, and `max_events_per_eval` capping (`default: 500`, `max: 5000`).
- **Approval & execution posture:** Purely analytical and observational. Never auto-approves actions, never blocks tool execution, never hangs unattended runs, and never spawns subprocesses.
- **Dependencies & isolation:** Python 3.10+ standard library only (`none declared` in packaging), host-isolation compatible (`isolation.verdict == "host"`).

## Development

```bash
PYTHONDONTWRITEBYTECODE=1 pytest -v
ruff check .
hermes plugins validate --install-deps --json .
hermes plugins doctor .
```

## License

MIT License © 2026 Neal Frazier Tech (1nc0gn30).

Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform
