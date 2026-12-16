# Security Policy — Hermes Threat Rules (`threat-rules`)

## Supported Versions

| Version | Supported |
|---|---|
| `1.2.x` | Yes |
| `1.1.x` | Security fixes via upgrade to `1.2.x` |
| `1.0.x` | Security fixes via upgrade to `1.2.x` |

## Security Architecture & Threat Model

`hermes-threat-rules` is designed strictly for **offline static validation, deterministic SIEM query translation, and bounded structured log evaluation**:

- **Zero network calls:** No outbound HTTP, DNS, socket, or RPC calls exist anywhere in the codebase (`requires_env: []`).
- **Zero binary or malware execution:** The plugin operates purely on rule text and JSON event dictionaries in memory. It never executes user binaries, malware samples, or shell commands, and never invokes `eval`, `exec`, `pickle`, or dynamic code loading on untrusted inputs. When `threat_eval_events` evaluates a Sigma `|re` predicate, regex matching runs out-of-process in a short-lived local isolated Python worker (`python -I -B _regex_worker.py`, stdlib-only `json`/`re`/`sys`, zero network calls, zero file I/O) started with a minimal scrubbed environment (forwarding only `PATH`, locale, temp dir, and Windows system variables; stripping all host credentials and secrets) so catastrophic backtracking can be terminated immediately without stalling the Hermes gateway. Non-`|re` evaluations and all other tools spawn zero subprocesses.
- **Zero third-party dependencies:** Runtime uses Python 3.10+ standard library modules only (`hermes_yaml` and `hermes_constants` are optional host imports wrapped in `ImportError` fallbacks).

### Adversarial & Resource-Exhaustion Bounds

All untrusted rule and log inputs are bounded before parsing or evaluation:

- **Input size & structure limits:**
  - Maximum rule payload: `262,144` bytes (256 KiB).
  - Maximum YAML lines: `4,000`; nesting depth: `24`; total nodes: `10,000`.
  - Raw NUL bytes (`\x00`) rejected in YARA and Sigma rule inputs.
  - YAML anchors (`&name`), aliases (`*name`), merge keys (`<<`), and explicit YAML tags (`!!...`) are rejected **before** both `hermes_yaml.safe_load` and the pure-Python YAML fallback parser, neutralizing YAML alias expansion ("Billion Laughs") payloads.
- **YARA / YARA-X bounds:**
  - Maximum `200` rules per call, `500` strings per rule, `4,096` hex tokens per pattern, `32` nested hex groups, `1,000,000` max jump bound, and `64` condition parenthesis nesting depth.
  - Static ReDoS risk linting (`REDOS_RISK_REGEX`) on regex strings.
- **Sigma evaluation & translation bounds:**
  - Maximum `256` selections, `32` condition expressions, `8,192` condition chars, `1,024` condition tokens, and `32` nested parentheses/`not` depth.
  - Static stdlib ReDoS pre-filter rejects nested repeating quantifiers, overlapping quantified alternations, nullable quantified branches, numeric/named/conditional backreferences, quantified lookarounds, and excessive repeat counts (`UNSAFE_SIGMA_REGEX`) across validation, translation, and evaluation.
  - Hard execution-time bounds on `eval_sigma_events`: tool-supplied `|re` patterns never execute `re.search` inside the Hermes gateway process. Matching runs in the lazily spawned `_regex_worker.py` subprocess under a per-match hard timeout (`match_timeout_ms`, default `250 ms`, range `25..2000 ms`) and a total wall-clock evaluation budget (`timeout_ms`, default `2000 ms`, range `50..5000 ms`) checked before every event (including non-`|re` rules) and every regex match, with a cap of `MAX_REGEX_TIMEOUTS_PER_EVAL = 3`. On timeout, the worker process group is immediately terminated (`SIGKILL` on POSIX / `kill()` on Windows) and reaped, and the timed-out `(pattern, flags)` pair is cached so it is never retried on subsequent events in the same evaluation.
  - Iterative O(`|text| * |pattern|`) Sigma wildcard matcher prevents exponential backtracking on dense `*`/`?` wildcards.
  - Combinatorial guard prevents OOM expansion on high-arity `N of selection*` quantifiers during SIEM translation.
  - Event evaluation caps at `max_events_per_eval` (default `500`, hard cap `5,000`), field comparison slices at `16,384` chars, and flattened keyword scans cap at `1,024` strings per event.

### Redaction & Filesystem Safety

- **Secret and path redaction:** All error envelopes, optional `include_events` snapshots, and opt-in `post_tool_call` previews pass through Hermes `ctx.redact_text(text, force=True)` plus stdlib regex fallbacks for private key blocks (including truncated headers), Bearer/JWT/API tokens, URL credentials, and Linux/macOS/Windows user home directory paths. ANSI escape sequences and control characters are stripped before persistence.
- **Read-only by default:** Normal tool calls (`threat_validate_yara`, `threat_validate_sigma`, `threat_sigma_translate`, `threat_eval_events`) and all slash commands (`/threat-rules status`, `/threat-rules stats`, `/threat-rules targets`, `/threat-rules help`) perform zero filesystem writes and do not create directories under `HERMES_HOME`.
- **Opt-in passive hook storage:** Only when the user explicitly sets `passive_ioc_watch: true` and an external tool call matches a local keyword in `<HERMES_HOME>/plugin-data/threat-rules/watchlist.json` does the plugin write `<HERMES_HOME>/plugin-data/threat-rules/matches.json`.
  - Refuses symlinks on `plugin-data`, `plugin-data/threat-rules`, `watchlist.json`, `matches.json`, and `.matches.lock`.
  - Uses `O_NOFOLLOW` and `fstat` regular-file checks with size caps (`128 KiB` for watchlist, `256 KiB` for matches).
  - Writes via atomic temp-file replacement with `0o600` file permissions coordinated by an in-process lock and POSIX `flock` advisory lock.
  - Strictly caps persisted keys (`1,000` keywords, `1,000` tools) and recent preview ring buffer (`50` entries, `160` chars each).

## NousResearch Plugin Policy Disclosures

- **Rule 11 (Host Isolation & Official API Surface):** Uses only official `PluginContext` methods (`register_tool`, `register_hook`, `register_command`, `register_skill`, `get_config`, `redact_text`, `on_unload`) guarded for minimal test contexts. Never monkeypatches Hermes internals or registers unofficial CLI/session hooks. Maintains `isolation.verdict == "host"` and `host_ready == true`.
- **Rule 12 (Credential Hygiene & Passive Hook Posture):** Declares `requires_env: []`, never reads `.env` or `auth.json`, redacts sensitive values prior to matching or persistence, skips its own tools in `post_tool_call`, never blocks tool execution, and never mutates tool results.
- **Rule 13 (Transparent Disclosures):** All hooks (`post_tool_call`, opt-in and disabled by default), configuration keys (`passive_ioc_watch`, `max_events_per_eval`), local data paths (`<HERMES_HOME>/plugin-data/threat-rules/`), the isolated local Python regex worker subprocess (`_regex_worker.py`, spawned only for Sigma `|re` evaluation with scrubbed environment and hard kill on timeout), and resource/time bounds are explicitly declared in `plugin.yaml`, `README.md`, and this document.
- **Rule 17 (No Binary/Bytecode Payloads):** No compiled binaries, archives, or `.pyc`/`.pyo` bytecode files are committed; verified in CI and via `scan_plugin_payloads.py`.

## Responsible Disclosure

If you discover a security vulnerability (such as a ReDoS bypass, parser DoS, redaction bypass, symlink/path traversal issue, or unexpected filesystem write), please report it privately rather than opening a public issue:

1. Open a private GitHub Security Advisory at:
   `https://github.com/1nc0gn30/hermes-threat-rules/security/advisories/new`
2. Include a minimal reproduction rule or payload, the affected version (`plugin.yaml`), and the observed vs. expected behavior.
3. Maintainer (`@1nc0gn30`) targets initial acknowledgement within 72 hours and coordinated fix/release disclosure once verified.

---

MIT License © 2026 Neal Frazier Tech (1nc0gn30).
Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform
