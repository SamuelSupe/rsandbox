from __future__ import annotations

import asyncio
import json
from typing import Any

from ..sandbox import Sandbox
from ._common import (
    SandboxToolDefinition,
    _ToolkitBase,
    build_sandbox_tool_definitions,
    format_tool_output_text,
    normalize_tool_args,
)


class OpenAISandboxToolkit(_ToolkitBase):
    """OpenAI Chat Completions / Responses / OpenAI Agents SDK adapter for rsandbox."""

    @property
    def tools(self) -> list[dict[str, Any]]:
        """OpenAI `tools=[...]` function calling schema list."""
        return [
            {"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.input_schema}}
            for t in self._defs
        ]

    def execute_tool_call(self, name: str, arguments: str | dict[str, Any]) -> str:
        """Executes an OpenAI function tool call and returns string output for the tool message."""
        tool = self._by_name.get(name)
        if tool is None:
            return json.dumps({"error": f"Unknown tool '{name}'"})
        try:
            args = normalize_tool_args(arguments, allow_json_str=True)
            return format_tool_output_text(tool.handler(args))
        except Exception as exc:
            return json.dumps({"error": str(exc)})

    def as_openai_agents_tools(self) -> list[Any]:
        """Wraps tools as `agents.FunctionTool` instances when `openai-agents` is installed."""
        from agents import FunctionTool  # type: ignore[import-not-found]

        def _make_invoker(tool_def: SandboxToolDefinition):
            async def _invoke(_ctx: Any, args_json: str) -> str:
                try:
                    parsed = normalize_tool_args(args_json, allow_json_str=True)
                    out = await asyncio.to_thread(tool_def.handler, parsed)
                    return format_tool_output_text(out)
                except Exception as exc:
                    return json.dumps({"error": str(exc)})
            return _invoke

        return [
            FunctionTool(name=t.name, description=t.description, params_json_schema=t.input_schema, on_invoke_tool=_make_invoker(t))
            for t in self._defs
        ]


def build_openai_tools(
    sandbox: Sandbox,
    *,
    include_shell: bool = True,
    include_python: bool = False,
    include_services: bool = False,
    include_sqlite: bool = True,
) -> OpenAISandboxToolkit:
    return OpenAISandboxToolkit(
        build_sandbox_tool_definitions(
            sandbox, include_shell=include_shell, include_python=include_python,
            include_services=include_services, include_sqlite=include_sqlite,
        )
    )
