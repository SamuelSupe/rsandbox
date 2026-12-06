from __future__ import annotations

import asyncio
import json
from typing import Any

from ..sandbox import Sandbox
from ._common import SandboxToolDefinition, build_sandbox_tool_definitions


class OpenAISandboxToolkit:
    """OpenAI Chat Completions / Responses / OpenAI Agents SDK adapter for rsandbox."""

    def __init__(self, tools: list[SandboxToolDefinition]) -> None:
        self._defs = tools
        self._by_name = {t.name: t for t in tools}

    @property
    def tools(self) -> list[dict[str, Any]]:
        """OpenAI `tools=[...]` function calling schema list."""
        return [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema,
                },
            }
            for t in self._defs
        ]

    def execute_tool_call(self, name: str, arguments: str | dict[str, Any]) -> str:
        """Executes an OpenAI function tool call and returns string output for the tool message."""
        tool = self._by_name.get(name)
        if tool is None:
            return json.dumps({"error": f"Unknown tool '{name}'"})
        try:
            args = json.loads(arguments) if isinstance(arguments, str) else dict(arguments)
            if not isinstance(args, dict):
                return json.dumps({"error": "Tool arguments must decode to a JSON object"})
            out = tool.handler(args)
            return out.text
        except Exception as exc:
            return json.dumps({"error": str(exc)})

    def as_openai_agents_tools(self) -> list[Any]:
        """Wraps tools as `agents.FunctionTool` instances when `openai-agents` is installed."""
        from agents import FunctionTool  # type: ignore[import-not-found]

        def _make_invoker(tool_def: SandboxToolDefinition):
            async def _invoke(_ctx: Any, args_json: str) -> str:
                try:
                    parsed = json.loads(args_json) if args_json else {}
                    if not isinstance(parsed, dict):
                        return json.dumps({"error": "Tool arguments must decode to a JSON object"})
                    out = await asyncio.to_thread(tool_def.handler, parsed)
                    return out.text
                except Exception as exc:
                    return json.dumps({"error": str(exc)})

            return _invoke

        return [
            FunctionTool(
                name=tool.name,
                description=tool.description,
                params_json_schema=tool.input_schema,
                on_invoke_tool=_make_invoker(tool),
            )
            for tool in self._defs
        ]


def build_openai_tools(
    sandbox: Sandbox,
    *,
    include_shell: bool = True,
    include_python: bool = False,
    include_services: bool = False,
    include_sqlite: bool = True,
) -> OpenAISandboxToolkit:
    defs = build_sandbox_tool_definitions(
        sandbox,
        include_shell=include_shell,
        include_python=include_python,
        include_services=include_services,
        include_sqlite=include_sqlite,
    )
    return OpenAISandboxToolkit(defs)
