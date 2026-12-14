"""Hermes Threat Rules plugin: offline YARA/YARA-X & Sigma validation, translation, and evaluation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import schemas, tools

TOOLSET = "threat_rules"
__version__ = tools.PLUGIN_VERSION


def register(ctx: Any) -> None:
    """Register tools, passive hook, slash command, skill, and unload callback with Hermes."""
    tools.bind_ctx(ctx)

    ctx.register_tool(
        name="threat_validate_yara",
        toolset=TOOLSET,
        schema=schemas.VALIDATE_YARA,
        handler=tools.validate_yara_tool,
        description="Validate and lint a YARA or YARA-X rule offline.",
    )
    ctx.register_tool(
        name="threat_validate_sigma",
        toolset=TOOLSET,
        schema=schemas.VALIDATE_SIGMA,
        handler=tools.validate_sigma_tool,
        description="Validate a Sigma rule (YAML or JSON) against schema, ATT&CK tags, and condition refs.",
    )
    ctx.register_tool(
        name="threat_sigma_translate",
        toolset=TOOLSET,
        schema=schemas.SIGMA_TRANSLATE,
        handler=tools.sigma_translate_tool,
        description="Translate a Sigma rule offline into Splunk SPL, KQL, Lucene, or extended grep.",
    )
    ctx.register_tool(
        name="threat_eval_events",
        toolset=TOOLSET,
        schema=schemas.EVAL_EVENTS,
        handler=tools.eval_events_tool,
        description="Evaluate a Sigma rule offline against structured JSON log events.",
    )

    if hasattr(ctx, "register_hook"):
        ctx.register_hook("post_tool_call", tools.on_post_tool_call)

    if hasattr(ctx, "register_command"):
        ctx.register_command(
            name="threat-rules",
            handler=tools.handle_slash_command,
            description="Inspect Hermes Threat Rules status, stats, SIEM targets, and help.",
            args_hint="[status | stats | targets | help]",
        )

    if hasattr(ctx, "register_skill"):
        skills_dir = Path(__file__).parent / "skills"
        if skills_dir.is_dir() and not skills_dir.is_symlink():
            for child in sorted(skills_dir.iterdir()):
                skill_md = child / "SKILL.md"
                if (
                    child.is_dir()
                    and not child.is_symlink()
                    and skill_md.is_file()
                    and not skill_md.is_symlink()
                ):
                    ctx.register_skill(child.name, skill_md)

    if hasattr(ctx, "on_unload"):
        ctx.on_unload(tools.unbind_ctx)
