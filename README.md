# Hermes Threat Rules (`threat-rules`) — v1.2.0

![Threat Rules Hermes Plugin Banner](docs/banner.png)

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
| `threat_validate_yara` | Structurally validate and lint YARA / YARA-X rules: rule headers, modifiers, tags, balanced braces, `meta:`, `strings:`, `condition:`, hex byte patterns & jump bounds, regex syntax & ReDoS risk warnings, undefined/unused string references, `<4`-byte and unbounded `.*` performance lints, plus YARA-X strictness lints (duplicate string modifier errors, standard YARA/YARA-X module import checks including `vt`, and reserved-keyword rule name errors). |
| `threat_validate_sigma` | Validate Sigma rules (YAML string or JSON object) for required fields (`title`, `logsource`, `detection.condition`), UUID `id`, `status`, `level`, MITRE ATT&CK `tags` with structured `mitre_attack` (`{"tactics": [...], "techniques": [...]}`) extraction, condition selection references & depth bounds, `|cidr`/`|gt`/`|exists` typing, and ReDoS-safe `|re` regexes. |
| `threat_sigma_translate` | Deterministically translate a Sigma rule offline into `splunk` (SPL, including `cidrmatch`), `kql` (Microsoft Sentinel/Defender KQL, including `ipv4_is_in_range`/`ipv6_is_in_range`), `lucene` (Elastic/OpenSearch), or `grep` (extended regex summary). |
| `threat_eval_events` | Evaluate a Sigma rule offline against an array of structured JSON log event objects with full boolean logic (`and`, `or`, `not`, parentheses, `1 of selection*`, `all of them`), field modifiers (`|contains`, `|startswith`, `|endswith`, `|all`, `|re`, `|cased`, `|exists`, `|cidr`, `|gt`/`|gte`/`|lt`/`|lte`), optional wall-clock total budget (`timeout_ms`) and per-match regex timeout (`match_timeout_ms`) executed in a separately terminable isolated worker for `|re`, and field-coverage blind-spot reporting (`unseen_fields`). |

### YARA-X Strictness Lints (`threat_validate_yara`)

- **Duplicate string modifiers (`DUPLICATE_STRING_MODIFIER`, error):** Flags repeated modifiers on the same text, hex, or regex declaration (e.g., `ascii ascii`, `nocase nocase`, `wide wide`, `private private`, or repeated inline regex flags such as `/pattern/ii`).
- **Standard module import checks (`UNKNOWN_IMPORT_MODULE`, warning):** Validates `import "<module>"` against the 15 standard YARA / YARA-X modules (`pe`, `elf`, `math`, `hash`, `vt`, `dotnet`, `console`, `cuckoo`, `magic`, `time`, `string`, `macho`, `dex`, `lnk`, `crx`) and emits a warning for non-standard module names.
- **Reserved-keyword rule names (`INVALID_RULE_NAME`, error):** Rejects rule names colliding with YARA / YARA-X reserved keywords (`condition`, `strings`, `meta`, `private`, `global`, `import`, `include`, `rule`, `and`, `or`, `not`, `true`, `false`, `all`, `any`, `of`, `them`, `for`, `in`, `filesize`, `entrypoint`, `defined`, `startswith`, `endswith`, `icontains`, `contains`, `matches`, `xor`, `base64`, `wide`, `ascii`, `nocase`, `fullword`, and integer-read intrinsics).

### Structured MITRE ATT&CK Extraction (`threat_validate_sigma`)

`threat_validate_sigma` parses validated `tags` into a deterministic `mitre_attack` object:

```json
{
  "mitre_attack": {
    "tactics": ["defense-evasion", "execution"],
    "techniques": ["T1059", "T1059.001"]
  }
}
```

- Recognizes `attack.<tactic>` (normalizing underscores to hyphens, e.g., `attack.defense_evasion` -> `defense-evasion`), `attack.tNNNN` (`T1059`), and sub-techniques `attack.tNNNN.NNN` (`T1059.001`).
- Output arrays are deduplicated and sorted; invalid tags produce validation errors and are excluded.

### Field-Coverage Blind-Spot Reporting & Bounded Evaluation (`threat_eval_events`)

- **`unseen_fields`**: sorted list of Sigma detection field names referenced across the rule's selections that did not appear in any evaluated event (accounting for direct keys, dot-nested paths, and case-insensitive flat matches). This highlights telemetry schema mismatches or missing fields during offline rule testing.
- **Per-match regex timeout & total evaluation budget**:
  - Optional tool parameters `timeout_ms` (total wall-clock budget across all events; default `2000`, range `50`–`5000`) and `match_timeout_ms` (per-match timeout for Sigma `|re`; default `250`, range `25`–`2000`).
  - `|re` matching never executes inside the Hermes gateway process; it lazily spawns a short-lived local isolated Python worker (`python -I -B _regex_worker.py`) with a minimal scrubbed environment and kills/reaps the worker process group immediately on timeout. Non-`|re` rules spawn zero subprocesses.
  - Responses include structured budget telemetry: `timed_out`, `budget_exceeded`, `regex_timeouts`, `evaluated_events`, `skipped_events`, `budget_ms`, `match_timeout_ms`, and `elapsed_ms`.

## Hook (`provides_hooks`)

- **`post_tool_call`** (strictly opt-in; disabled by default):
  - Controlled by `passive_ioc_watch: false` (default).
  - When explicitly enabled by the user, reads local keywords from `<HERMES_HOME>/plugin-data/threat-rules/watchlist.json`, checks redacted tool-call previews (skipping its own tools), and updates compact local match counts in `<HERMES_HOME>/plugin-data/threat-rules/matches.json`.
  - Purely observational: never blocks execution, never mutates tool results, and never stores raw secrets.

## Slash Command

- `/threat-rules status` — Display version, `passive_ioc_watch` state, `max_events_per_eval`, loaded watchlist count, and local match count (read-only).
- `/threat-rules stats` — Display supported SIEM targets, YARA-X and Sigma lint capabilities, evaluation bounds, and bounded session/persisted hook counters (strictly read-only; creates zero files or directories on a fresh `HERMES_HOME`).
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

### Validate a YARA / YARA-X rule

```json
{
  "rule": "import \"vt\"\nrule Detect_ShadowCopy_Delete : ransomware {\n  meta:\n    author = \"analyst\"\n    description = \"Detects shadow copy deletion command\"\n  strings:\n    $cmd = \"vssadmin delete shadows\" nocase ascii\n    $mz = { 4D 5A 90 00 ?? [1-4] 50 45 }\n  condition:\n    $mz and $cmd\n}"
}
```

### Validate a Sigma rule with MITRE ATT&CK extraction

```json
{
  "rule": "title: Suspicious Encoded PowerShell\nid: 7a8b9c0d-1234-4abc-9def-0123456789ab\nstatus: test\nlevel: high\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\\\powershell.exe'\n    CommandLine|contains|all:\n      - '-enc'\n      - 'bypass'\n  condition: selection\ntags:\n  - attack.execution\n  - attack.t1059.001\n"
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
- **Registered hooks & default mode:** Registers `post_tool_call` (declared in `plugin.yaml`), **disabled by default** (`passive_ioc_watch: false`). When opted in by the user, it inspects bounded previews of external tool calls (skipping this plugin's own 4 tools), redacts credentials and home directory paths prior to matching or persistence, and never blocks or mutates tool results.
- **Credentials & secrets:** Never reads `.env`, `auth.json`, or external credential stores (`requires_env: []`). Redacts sensitive tokens (via Hermes `ctx.redact_text(text, force=True)` plus stdlib fallbacks for private key blocks including truncated headers, Bearer/JWT/API tokens, URL credentials, and Linux/macOS/Windows user home directory paths) before keyword matching, persistence, error responses, or optional `include_events` snapshots.
- **Filesystem reads & writes:** Zero filesystem writes during normal tool usage and read-only slash commands (`/threat-rules status`, `/threat-rules stats`, `/threat-rules targets`, `/threat-rules help`). When opt-in `passive_ioc_watch` is enabled:
  - Reads `<HERMES_HOME>/plugin-data/threat-rules/watchlist.json` (max 128 KiB, up to 500 keywords, `O_NOFOLLOW`).
  - On a keyword match, updates `<HERMES_HOME>/plugin-data/threat-rules/matches.json` via atomic temporary-file replacement (`0o600` permissions) coordinated with an in-process lock and POSIX advisory lock file `<HERMES_HOME>/plugin-data/threat-rules/.matches.lock` (`0o600`).
  - Refuses symlinks on `plugin-data`, `plugin-data/threat-rules`, and all state files before reading or writing. Never writes into the plugin installation directory.
- **Adversarial & DoS bounds:** Enforces input byte limits (256 KiB), YAML anchor/alias/merge-key rejection (blocking YAML alias expansion bombs), nesting/node caps, Sigma condition parenthesis/`not` depth caps (`32`), static ReDoS pre-filtering on Sigma `|re` patterns, linear-time wildcard matching, `max_events_per_eval` capping (`default: 500`, `max: 5000`), a total evaluation wall-clock budget across all events (`timeout_ms`, default `2000 ms`, range `50..5000 ms`), and per-match hard timeouts (`match_timeout_ms`, default `250 ms`, range `25..2000 ms`, max `3` regex timeouts per evaluation) inside a separately terminable local isolated Python worker (`_regex_worker.py`).
- **Subprocess & execution posture:** Purely analytical and observational. Never auto-approves actions, never blocks tool execution, never hangs unattended runs, and never executes user binaries, malware samples, or shell commands (`shell=False`). The sole subprocess is a short-lived local isolated Python regex worker (`python -I -B _regex_worker.py`, stdlib-only `json`/`re`/`sys`, zero network or file I/O, minimal scrubbed environment stripping all host credentials/secrets) lazily spawned only when `threat_eval_events` evaluates a Sigma `|re` predicate, terminated (`SIGKILL` process group on POSIX / `kill()` on Windows) and reaped immediately on timeout, and closed on evaluation exit. Non-`|re` evaluations and all other tools spawn zero subprocesses.
- **Dependencies & isolation:** Python 3.10+ standard library only (`none declared` in packaging), host-isolation compatible (`isolation.verdict == "host"`).

See [SECURITY.md](SECURITY.md) for the complete security architecture, Rule 11/12/13 disclosures, and vulnerability reporting instructions, and [CHANGELOG.md](CHANGELOG.md) for release history.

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
