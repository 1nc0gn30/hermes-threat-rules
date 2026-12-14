# Changelog

All notable changes to `hermes-threat-rules` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-14

### Added
- **YARA-X strictness lints in `threat_validate_yara`:**
  - Detect duplicate string modifiers on text, hex, and regex string declarations (e.g., `ascii ascii`, `nocase nocase`, `wide wide`, `private private`, and duplicate inline regex flags `/pattern/ii`) with error code `DUPLICATE_STRING_MODIFIER`.
  - Added `"vt"` to the standard YARA / YARA-X module set (`pe`, `elf`, `math`, `hash`, `vt`, `dotnet`, `console`, `cuckoo`, `magic`, `time`, `string`, `macho`, `dex`, `lnk`, `crx`) and refined `UNKNOWN_IMPORT_MODULE` warning messaging for non-standard module imports.
  - Verified reserved-keyword rule name rejection (`INVALID_RULE_NAME`) across all YARA / YARA-X reserved keywords.
- **Structured MITRE ATT&CK extraction in `threat_validate_sigma`:**
  - Added deterministic `mitre_attack: {"tactics": [...], "techniques": [...]}` output parsed from validated Sigma `tags` (`attack.<tactic>`, `attack.tNNNN`, `attack.tNNNN.NNN`), with hyphen-normalized tactics, uppercase technique/sub-technique IDs, sorting, and deduplication.
- **Field-coverage blind-spot reporting in `threat_eval_events`:**
  - Added `unseen_fields`: sorted list of Sigma rule detection field names that did not appear in any evaluated event.
- **Read-only `/threat-rules stats` slash subcommand:**
  - Reports supported SIEM targets, YARA-X/Sigma lint capabilities, evaluation bounds, and bounded in-session and persisted hook counters without creating any files or directories on a fresh `HERMES_HOME`.
- **Documentation & Security Policy:**
  - Embedded `docs/banner.png` in `README.md` and documented all `1.1.0` capabilities.
  - Added `SECURITY.md` covering offline threat model, resource bounds, Rule 11/12/13/17 disclosures, and responsible disclosure.
  - Added `CHANGELOG.md`.
- **Tests:**
  - Added tests for YARA-X duplicate string modifiers, unknown module import warnings and all 15 standard modules, all reserved-keyword rule names, MITRE ATT&CK tactic/technique/sub-technique extraction, `unseen_fields` blind-spot reporting, `/threat-rules stats`, hot-reload lifecycle (`register` -> `on_unload` -> `register`), multi-profile `HERMES_HOME` switching, and multi-tool thread concurrency.

### Changed
- Upgraded GitHub Actions CI workflow (`.github/workflows/ci.yml`) to `actions/checkout@v7` and `actions/setup-python@v7` while preserving `NousResearch/hermes-agent/.github/actions/plugin-validate@main` with `path: .`.
- Updated `plugin.yaml`, `tools.py`, `__init__.py`, `schemas.py`, `skills/threat-rules/SKILL.md`, and `README.md` for release `1.1.0`.

## [1.0.0] - 2026-10-01

### Added
- Initial release of `hermes-threat-rules` (Python 3.10+ stdlib-only, manifest version 2, host isolation).
- `threat_validate_yara`: offline YARA/YARA-X structural validator and performance linter (headers, sections, hex byte patterns & jump bounds, regex compilation & ReDoS lint, undefined/unused string references, `<4`-byte short strings).
- `threat_validate_sigma`: offline Sigma rule validator supporting YAML and JSON inputs with pure-Python bounded YAML fallback parser, YAML alias/anchor bomb protection, condition AST validation, modifier typing, and static ReDoS rejection.
- `threat_sigma_translate`: deterministic Sigma-to-SIEM compiler for Splunk SPL (`splunk`), Microsoft Sentinel/Defender KQL (`kql`), Elastic/OpenSearch Lucene (`lucene`), and extended regex (`grep`).
- `threat_eval_events`: offline Sigma event evaluator with boolean logic, quantifiers, field modifiers, linear-time wildcard matching, `max_events_per_eval` capping, and redacted `include_events` snapshots.
- Opt-in passive `post_tool_call` IOC keyword observer (`passive_ioc_watch: false` default) with symlink refusal, `O_NOFOLLOW` reads, redaction, advisory POSIX locking, and atomic `0o600` writes.
- `/threat-rules [status | targets | help]` slash command and bundled `threat-rules` Hermes skill.

---

MIT License © 2026 Neal Frazier Tech (1nc0gn30).
Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform
