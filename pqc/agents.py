"""Runs the judgment skills headless, locked down, and logged.

A skill session can read files inside the one repo it was given and return one
structured result. It has no connectors, no plugins, no user settings, no
network and no write tools; the session's own tool list is checked and the run
aborts if anything else is there. Everything a session reads is untrusted, so
callers validate the result before applying any of it.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pqc.resources import data_dir

ALLOWED_TOOLS = ("Read", "Grep", "Glob")
OUTPUT_TOOL = "StructuredOutput"
SKILLS_DIR = data_dir("skills", checkout="skills/skills")

_SKILL_NAME = re.compile(r"[a-z][a-z0-9-]*")
_FRONT_MATTER = re.compile(r"\A---\n.*?\n---\n", re.S)


class AgentError(Exception):
    pass


@dataclass(frozen=True)
class AgentCall:
    skill: str
    prompt: str
    schema: dict
    roots: tuple = ()  # directories the session may read; empty means no file tools
    label: str = ""


Runner = Callable[[AgentCall], dict]


def repo_name(location: str) -> str | None:
    parts = location.split("/")
    return parts[1] if len(parts) >= 3 and parts[0] == "repo" and parts[1] else None


def skill_instructions(skill: str, skills_dir: Path = SKILLS_DIR) -> str:
    if not _SKILL_NAME.fullmatch(skill):
        raise AgentError(f"{skill!r} is not a skill name")
    path = Path(skills_dir) / skill / "SKILL.md"
    if not path.is_file():
        raise AgentError(f"skill {skill} not found at {path}")
    return _FRONT_MATTER.sub("", path.read_text(), count=1).strip()


class AgentLog:
    """One JSON object per line: every call, every tool use, every result."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("")

    def write(self, **entry: Any) -> None:
        with self.path.open("a") as handle:
            handle.write(json.dumps(entry, sort_keys=True, default=str) + "\n")


def _escapes(pattern: str) -> bool:
    return pattern.startswith(("/", "~")) or ".." in Path(pattern).parts


def path_allowed(tool: str, tool_input: dict, roots: tuple) -> tuple[bool, str]:
    """Whether a tool call stays inside the directories the session was given."""
    if tool == OUTPUT_TOOL:
        return True, ""
    if tool not in ALLOWED_TOOLS or not roots:
        return False, f"the tool {tool} is not available to this skill"
    if tool == "Glob" and _escapes(str(tool_input.get("pattern", ""))):
        return False, "the pattern reaches outside the repository"
    if tool == "Grep" and _escapes(str(tool_input.get("glob", ""))):
        return False, "the glob reaches outside the repository"
    raw = tool_input.get("file_path") if tool == "Read" else tool_input.get("path")
    if tool == "Read" and not raw:
        return False, "no file was named"
    if raw is not None:
        raw = str(raw)
        # The runtime may expand "~" or trim padding after this check has run.
        if raw != raw.strip() or raw.startswith("~"):
            return False, "the path is not a plain path inside the repository"
    resolved_roots = [Path(root).resolve() for root in roots]
    target = Path(str(raw)) if raw else resolved_roots[0]
    if not target.is_absolute():
        target = resolved_roots[0] / target
    try:
        resolved = target.resolve()
    except OSError:
        return False, "the path could not be resolved"
    if any(resolved == root or resolved.is_relative_to(root) for root in resolved_roots):
        return True, ""
    return False, "the path is outside the repository this skill was given"


def check_init(data: dict, roots: tuple) -> None:
    """Abort unless the session has only the tools this skill is allowed."""
    expected = {OUTPUT_TOOL} | (set(ALLOWED_TOOLS) if roots else set())
    extra = sorted(set(data.get("tools") or []) - expected)
    if extra:
        raise AgentError(f"the session exposes tools it must not have: {', '.join(extra)}")
    if data.get("mcp_servers"):
        raise AgentError("the session has a connector loaded; skills run with none")


def _load_sdk():
    import claude_agent_sdk

    return claude_agent_sdk


class SdkRunner:
    """Runs one AgentCall through the Claude Agent SDK."""

    def __init__(
        self,
        model: str,
        budget_usd: float,
        log: AgentLog,
        skills_dir: Path = SKILLS_DIR,
        max_turns: int = 12,
        sdk=None,
    ) -> None:
        self.model = model
        self.budget_usd = budget_usd
        self.log = log
        self.skills_dir = skills_dir
        self.max_turns = max_turns
        self.sdk = sdk
        self.spent = 0.0

    def __call__(self, call: AgentCall) -> dict:
        remaining = round(self.budget_usd - self.spent, 6)
        if remaining <= 0:
            raise AgentError("the model budget for this run is spent")
        sdk = self.sdk
        if sdk is None:
            try:
                sdk = _load_sdk()
            except ImportError:
                raise AgentError(
                    "the agent runtime is not installed (uv sync --extra agents)"
                ) from None
        instructions = skill_instructions(call.skill, self.skills_dir)
        return asyncio.run(self._run(sdk, call, instructions, remaining))

    async def _run(self, sdk, call: AgentCall, instructions: str, remaining: float) -> dict:
        roots = tuple(Path(root).resolve() for root in call.roots)
        self.log.write(
            event="call",
            skill=call.skill,
            label=call.label,
            model=self.model,
            prompt=call.prompt,
            roots=[str(root) for root in roots],
        )

        async def guard(input_data, tool_use_id, context):
            tool = input_data.get("tool_name", "")
            tool_input = input_data.get("tool_input") or {}
            ok, reason = path_allowed(tool, tool_input, roots)
            if tool != OUTPUT_TOOL:
                self.log.write(
                    event="tool",
                    skill=call.skill,
                    label=call.label,
                    tool=tool,
                    input=tool_input,
                    allowed=ok,
                    reason=reason,
                )
            if ok:
                return {}
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }

        options = sdk.ClaudeAgentOptions(
            tools=list(ALLOWED_TOOLS) if roots else [],
            cwd=str(roots[0]) if roots else None,
            setting_sources=[],
            strict_mcp_config=True,
            mcp_servers={},
            plugins=[],
            skills=[],
            model=self.model,
            effort="low",
            max_turns=self.max_turns,
            max_budget_usd=remaining,
            system_prompt=instructions,
            hooks={"PreToolUse": [sdk.HookMatcher(matcher=None, hooks=[guard])]},
            output_format={"type": "json_schema", "schema": call.schema},
        )

        output, error, cost = None, "no structured result (the session ended without one)", 0.0
        try:
            async with contextlib.aclosing(
                sdk.query(prompt=call.prompt, options=options)
            ) as stream:
                async for message in stream:
                    if isinstance(message, sdk.SystemMessage) and message.subtype == "init":
                        check_init(message.data, roots)
                    elif isinstance(message, sdk.ResultMessage):
                        cost = float(message.total_cost_usd or 0.0)
                        if message.is_error or not isinstance(message.structured_output, dict):
                            error = f"no structured result ({message.subtype})"
                        else:
                            output, error = message.structured_output, None
        except AgentError as exc:
            output, error = None, str(exc)
        except Exception as exc:  # the runtime failing must not stop the run
            output, error = None, f"{type(exc).__name__}: {exc}"

        self.spent = round(self.spent + cost, 6)
        self.log.write(
            event="result",
            skill=call.skill,
            label=call.label,
            ok=error is None,
            cost_usd=cost,
            error=error,
            output=output,
        )
        if error is not None:
            raise AgentError(f"{call.skill} ({call.label}): {error}")
        return output
