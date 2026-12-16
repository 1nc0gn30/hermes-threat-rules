"""Tool JSON schemas for the Hermes Threat Rules plugin."""

from __future__ import annotations

VALIDATE_YARA = {
    "name": "threat_validate_yara",
    "description": (
        "Validate and lint a YARA or YARA-X detection rule offline. Checks rule headers, "
        "reserved-keyword rule names, modifiers, duplicate string modifiers, standard module imports, "
        "tags, balanced braces, meta/strings/condition sections, hex byte syntax, "
        "regex syntax, undefined string references, unused strings, and performance lints."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "rule": {
                "type": "string",
                "description": "Raw YARA or YARA-X rule source text (single or multi-rule).",
            },
        },
        "required": ["rule"],
    },
}

VALIDATE_SIGMA = {
    "name": "threat_validate_sigma",
    "description": (
        "Validate a Sigma detection rule (YAML string or JSON object/string) offline. "
        "Checks required fields (title, logsource, detection.condition), UUID id, status, "
        "level, MITRE ATT&CK tag format with structured mitre_attack tactic/technique extraction, "
        "selection references in condition, and field modifiers."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "rule": {
                "description": "Sigma rule as a YAML string, JSON string, or structured JSON object.",
                "anyOf": [
                    {"type": "string"},
                    {"type": "object"},
                ],
            },
        },
        "required": ["rule"],
    },
}

SIGMA_TRANSLATE = {
    "name": "threat_sigma_translate",
    "description": (
        "Deterministically translate a Sigma detection rule into an offline SIEM query: "
        "Splunk SPL ('splunk'), Microsoft Sentinel/Defender KQL ('kql'), "
        "Elastic/OpenSearch Lucene ('lucene'), or extended regex summary ('grep')."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "rule": {
                "description": "Sigma rule as a YAML string, JSON string, or structured JSON object.",
                "anyOf": [
                    {"type": "string"},
                    {"type": "object"},
                ],
            },
            "target": {
                "type": "string",
                "enum": ["splunk", "kql", "lucene", "grep"],
                "description": "Target SIEM query dialect: splunk, kql, lucene, or grep.",
            },
        },
        "required": ["rule", "target"],
    },
}

EVAL_EVENTS = {
    "name": "threat_eval_events",
    "description": (
        "Evaluate a Sigma detection rule offline against an array of structured JSON log event "
        "objects. Supports boolean logic (and, or, not, parentheses), quantifiers "
        "(1 of selection*, all of them), Sigma field modifiers (|contains, |startswith, "
        "|endswith, |all, |re, |cased, |exists, |cidr, |gt/|gte/|lt/|lte), bounded total "
        "evaluation budgets, isolated timeout-protected |re regex execution, and "
        "unseen_fields coverage blind spots."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "rule": {
                "description": "Sigma rule as a YAML string, JSON string, or structured JSON object.",
                "anyOf": [
                    {"type": "string"},
                    {"type": "object"},
                ],
            },
            "events": {
                "type": "array",
                "items": {"type": "object"},
                "description": "List of structured JSON log event objects to test against the rule.",
            },
            "include_events": {
                "type": "boolean",
                "description": (
                    "When true, include redacted compact snapshots of matched events in the response "
                    "(default: false)."
                ),
            },
            "timeout_ms": {
                "type": "integer",
                "minimum": 50,
                "maximum": 5000,
                "description": (
                    "Total evaluation wall-clock budget in milliseconds across all events "
                    "(default: 2000, range: 50..5000)."
                ),
            },
            "match_timeout_ms": {
                "type": "integer",
                "minimum": 25,
                "maximum": 2000,
                "description": (
                    "Per-match timeout in milliseconds for isolated Sigma |re regex execution "
                    "(default: 250, range: 25..2000)."
                ),
            },
        },
        "required": ["rule", "events"],
    },
}
