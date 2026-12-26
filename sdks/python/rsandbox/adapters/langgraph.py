from __future__ import annotations

import json
from typing import Any, Optional

from ..sandbox import Sandbox
from ._common import (
    SandboxToolDefinition,
    SandboxToolList,
    build_sandbox_tool_definitions,
    format_tool_output_text,
)

_JSON_PY_TYPES: dict[str, Any] = {
    "string": str, "integer": int, "number": float, "boolean": bool, "array": list[Any], "object": dict[str, Any],
}


def _build_pydantic_args_schema(tool: SandboxToolDefinition) -> Any:
    try:
        from pydantic import Field, create_model  # type: ignore[import-not-found]
    except ImportError:
        return tool.input_schema
    props = tool.input_schema.get("properties") or {}
    required = set(tool.input_schema.get("required") or [])
    fields: dict[str, tuple[Any, Any]] = {}
    for pname, pschema in props.items():
        schema_dict = pschema if isinstance(pschema, dict) else {}
        py_type = _JSON_PY_TYPES.get(schema_dict.get("type", ""), Any)
        desc = schema_dict.get("description")
        fields[pname] = (py_type, Field(..., description=desc)) if pname in required else (Optional[py_type], Field(default=None, description=desc))
    model_name = "".join(part.capitalize() for part in tool.name.split("_")) + "Input"
    return create_model(model_name, **fields)  # type: ignore[call-overload]


def _make_langgraph_runner(tool: SandboxToolDefinition):
    def _call(**kwargs: Any) -> str | list[dict[str, Any]]:
        try:
            out = tool.handler({k: v for k, v in kwargs.items() if v is not None})
        except Exception as exc:
            return json.dumps({"error": str(exc)})
        text = format_tool_output_text(out)
        if out.images:
            return ([{"type": "text", "text": text}] if text else []) + [
                {"type": "image_url", "image_url": {"url": f"data:{img['mime_type']};base64,{img['data']}"}}
                for img in out.images
            ]
        return text

    return _call


def build_langgraph_tools(
    sandbox: Sandbox,
    *,
    include_shell: bool = True,
    include_python: bool = False,
    include_services: bool = False,
    include_sqlite: bool = True,
    require_langchain: bool = False,
) -> SandboxToolList:
    """Returns LangGraph / LangChain StructuredTool instances if `langchain-core` is installed,
    or lightweight `SandboxToolDefinition` objects otherwise (unless `require_langchain=True`).
    """
    defs = build_sandbox_tool_definitions(
        sandbox, include_shell=include_shell, include_python=include_python,
        include_services=include_services, include_sqlite=include_sqlite,
    )
    try:
        from langchain_core.tools import StructuredTool  # type: ignore[import-not-found]
    except ImportError:
        if require_langchain:
            raise
        return defs
    return SandboxToolList(
        [
            StructuredTool.from_function(
                func=_make_langgraph_runner(t), name=t.name, description=t.description, args_schema=_build_pydantic_args_schema(t)
            )
            for t in defs
        ],
        defs.close,
    )
