from __future__ import annotations

from typing import Any

from ..sandbox import Sandbox
from ._common import SandboxToolDefinition, build_sandbox_tool_definitions


class AnthropicSandboxToolkit:
    """Anthropic Claude Messages API adapter with native multimodal image tool_result support."""

    def __init__(self, tools: list[SandboxToolDefinition]) -> None:
        self._defs = tools
        self._by_name = {t.name: t for t in tools}

    @property
    def tools(self) -> list[dict[str, Any]]:
        """Anthropic `tools=[...]` definition list."""
        return [
            {
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
            }
            for t in self._defs
        ]

    def execute_tool_use(self, tool_use_block: Any) -> dict[str, Any]:
        """Executes a Claude `tool_use` dict or SDK `ToolUseBlock` object and returns a `tool_result` block."""
        if isinstance(tool_use_block, dict):
            tool_use_id = str(tool_use_block["id"])
            name = str(tool_use_block["name"])
            raw_input = tool_use_block.get("input")
        else:
            tool_use_id = str(getattr(tool_use_block, "id"))
            name = str(getattr(tool_use_block, "name"))
            raw_input = getattr(tool_use_block, "input", None)
        if raw_input is None:
            args: dict[str, Any] = {}
        elif isinstance(raw_input, dict):
            args = dict(raw_input)
        else:
            return {
                "type": "tool_result",
                "tool_use_id": tool_use_id,
                "is_error": True,
                "content": "Tool input must be a JSON object",
            }
        tool = self._by_name.get(name)
        if tool is None:
            return {
                "type": "tool_result",
                "tool_use_id": tool_use_id,
                "is_error": True,
                "content": f"Unknown tool '{name}'",
            }
        try:
            out = tool.handler(args)
        except Exception as exc:
            return {
                "type": "tool_result",
                "tool_use_id": tool_use_id,
                "is_error": True,
                "content": str(exc),
            }
        if out.images:
            blocks: list[dict[str, Any]] = []
            if out.text:
                blocks.append({"type": "text", "text": out.text})
            for img in out.images:
                blocks.append(
                    {
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": img["mime_type"],
                            "data": img["data"],
                        },
                    }
                )
            return {
                "type": "tool_result",
                "tool_use_id": tool_use_id,
                "is_error": out.is_error,
                "content": blocks,
            }
        return {
            "type": "tool_result",
            "tool_use_id": tool_use_id,
            "is_error": out.is_error,
            "content": out.text,
        }


def build_anthropic_tools(
    sandbox: Sandbox,
    *,
    include_shell: bool = True,
    include_python: bool = False,
    include_services: bool = False,
    include_sqlite: bool = True,
) -> AnthropicSandboxToolkit:
    defs = build_sandbox_tool_definitions(
        sandbox,
        include_shell=include_shell,
        include_python=include_python,
        include_services=include_services,
        include_sqlite=include_sqlite,
    )
    return AnthropicSandboxToolkit(defs)
