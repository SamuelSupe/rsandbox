from __future__ import annotations

from typing import Any

from ..sandbox import Sandbox
from ._common import SandboxToolDefinition, SandboxToolList, build_sandbox_tool_definitions


class AnthropicSandboxToolkit:
    """Anthropic Claude Messages API adapter with native multimodal image tool_result support."""

    def __init__(self, tools: list[SandboxToolDefinition]) -> None:
        self._defs = tools
        self._by_name = {t.name: t for t in tools}

    def close(self) -> None:
        if isinstance(self._defs, SandboxToolList):
            self._defs.close()

    def __enter__(self) -> AnthropicSandboxToolkit:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def tools(self) -> list[dict[str, Any]]:
        """Anthropic `tools=[...]` definition list."""
        return [{"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in self._defs]

    def execute_tool_use(self, tool_use_block: Any) -> dict[str, Any]:
        """Executes a Claude `tool_use` dict or SDK `ToolUseBlock` object and returns a `tool_result` block."""
        if isinstance(tool_use_block, dict):
            tool_use_id, name, raw_input = str(tool_use_block["id"]), str(tool_use_block["name"]), tool_use_block.get("input")
        else:
            tool_use_id, name, raw_input = str(getattr(tool_use_block, "id")), str(getattr(tool_use_block, "name")), getattr(tool_use_block, "input", None)

        def _res(content: Any, is_error: bool) -> dict[str, Any]:
            return {"type": "tool_result", "tool_use_id": tool_use_id, "is_error": is_error, "content": content}

        if raw_input is None:
            args: dict[str, Any] = {}
        elif isinstance(raw_input, dict):
            args = dict(raw_input)
        else:
            return _res("Tool input must be a JSON object", True)

        tool = self._by_name.get(name)
        if tool is None:
            return _res(f"Unknown tool '{name}'", True)
        try:
            out = tool.handler(args)
        except Exception as exc:
            return _res(str(exc), True)
        if out.images:
            blocks: list[dict[str, Any]] = ([{"type": "text", "text": out.text}] if out.text else []) + [
                {"type": "image", "source": {"type": "base64", "media_type": img["mime_type"], "data": img["data"]}}
                for img in out.images
            ]
            return _res(blocks, out.is_error)
        return _res(out.text, out.is_error)


def build_anthropic_tools(
    sandbox: Sandbox,
    *,
    include_shell: bool = True,
    include_python: bool = False,
    include_services: bool = False,
    include_sqlite: bool = True,
) -> AnthropicSandboxToolkit:
    return AnthropicSandboxToolkit(
        build_sandbox_tool_definitions(
            sandbox, include_shell=include_shell, include_python=include_python,
            include_services=include_services, include_sqlite=include_sqlite,
        )
    )
