---
name: threat-rules
description: Author, lint, translate, and test YARA/YARA-X and Sigma threat detection rules offline using the threat_rules toolset.
---

# Threat Rules Detection Engineering Skill

Use the `threat_rules` toolset whenever authoring, reviewing, translating, or testing YARA/YARA-X or Sigma detection rules. All checks execute deterministically offline with zero external network calls.

## Available Tools

1. **`threat_validate_yara`** — Validate and lint YARA / YARA-X rules.
   - Checks rule headers, modifiers (`private`, `global`), tags, balanced braces, `meta:`, `strings:`, and `condition:`.
   - Enforces YARA-X strictness lints: duplicate string modifiers (`DUPLICATE_STRING_MODIFIER`), standard module imports including `vt` (`UNKNOWN_IMPORT_MODULE` warning), and reserved-keyword rule names (`INVALID_RULE_NAME`).
   - Validates hex byte patterns (`{ 4D 5A ?? [2-4] 90 }`) and jump bounds, regex syntax, undefined `$var` references, unused strings, missing `meta` (`description`/`author`), `<4`-byte short strings, unbounded `.*`/`.+` regexes, and `REDOS_RISK_REGEX` backtracking warnings.
2. **`threat_validate_sigma`** — Validate Sigma rules (YAML string or JSON object).
   - Checks `title`, `logsource`, `detection.condition`, UUID `id`, `status`, `level`, lowercase MITRE ATT&CK `tags` (`attack.execution`, `attack.t1059.001`), returns structured `mitre_attack` (`{"tactics": [...], "techniques": [...]}`), validates condition selection references and field modifiers (`|cidr`, `|gt`/`|gte`/`|lt`/`|lte`, `|exists`), and rejects catastrophic ReDoS patterns in `|re` (`UNSAFE_SIGMA_REGEX`) as well as YAML anchors/aliases.
3. **`threat_sigma_translate`** — Deterministically compile Sigma rules to SIEM queries.
   - Supported `target` values: `splunk` (SPL, including `cidrmatch`), `kql` (Microsoft Sentinel/Defender, including `ipv4_is_in_range`/`ipv6_is_in_range`), `lucene` (Elastic/OpenSearch), `grep` (extended regex summary).
4. **`threat_eval_events`** — Unit-test Sigma rules offline against realistic positive and negative JSON log event arrays before deploying to a SIEM, with bounded total evaluation budgets (`timeout_ms`, default `2000`, range `50..5000`), isolated timeout-protected `|re` regex matching (`match_timeout_ms`, default `250`, range `25..2000`), structured timeout/budget telemetry (`timed_out`, `budget_exceeded`, `skipped_events`), and `unseen_fields` blind-spot reporting for detection fields absent from all evaluated events.

## Recommended Authoring Workflow

1. Draft the YARA or Sigma rule with clear `description`, `author`, `level`, and lowercase MITRE ATT&CK tags.
2. Run `threat_validate_yara` or `threat_validate_sigma` and resolve all errors (`UNSAFE_SIGMA_REGEX`, `INVALID_CIDR`, `UNDEFINED_SELECTION`, etc.) and performance warnings (`SHORT_STRING`, `UNBOUNDED_REGEX`, `REDOS_RISK_REGEX`, `UNUSED_STRING`, `UNUSED_SELECTION`).
3. For Sigma rules, build at least 2 true-positive and 2 false-positive JSON log events and verify exact match indices (and check `unseen_fields` for field-name mismatches) with `threat_eval_events`.
4. Translate verified Sigma rules into the requested SIEM dialect(s) via `threat_sigma_translate`.
5. Use `/threat-rules status`, `/threat-rules stats`, or `/threat-rules targets` in chat for quick status, capabilities, hook counters, and dialect reference.
