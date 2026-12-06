from __future__ import annotations

import json
from typing import Any

from ..sandbox import Sandbox
from ._common import SandboxToolDefinition, build_sandbox_tool_definitions


def _json_type_to_python(prop: dict[str, Any]) -> Any:
    t = prop.get("type")
    if t == "string":
        return str
    if t == "integer":
        return int
    if t == "number":
        return float
    if t == "boolean":
        return bool
    if t == "array":
        return list[Any]
    if t == "object":
        return dict[str, Any]
    return Any


def _build_pydantic_args_schema(tool: SandboxToolDefinition) -> Any:
    try:
        from pydantic import Field, create_model  # type: ignore[import-not-found]
    except ImportError:
        return tool.input_schema

    props = tool.input_schema.get("properties") or {}
    required = set(tool.input_schema.get("required") or [])
    fields: dict[str, tuple[Any, Any]] = {}
    for pname, pschema in props.items():
        py_type = _json_type_to_python(pschema if isinstance(pschema, dict) else {})
        desc = pschema.get("description") if isinstance(pschema, dict) else None
        if pname in required:
            fields[pname] = (py_type, Field(..., description=desc))
        else:
            fields[pname] = (py_type | None, Field(default=None, description=desc))
    model_name = "".join(part.capitalize() for part in tool.name.split("_")) + "Input"
    return create_model(model_name, **fields)  # type: ignore[call-overload]


def _make_langgraph_runner(tool: SandboxToolDefinition):
    def _call(**kwargs: Any) -> str | list[dict[str, Any]]:
        filtered = {k: v for k, v in kwargs.items() if v is not None}
        try:
            out = tool.handler(filtered)
        except Exception as exc:
            return json.dumps({"error": str(exc)})
        if out.images:
            blocks: list[dict[str, Any]] = []
            if out.text:
                blocks.append({"type": "text", "text": out.text})
            for img in out.images:
                blocks.append(
                    {
                        "type": "image_url",
                        "image_url": {
                            "url": f"data:{img['mime_type']};base64,{img['data']}"
                        },
                    }
                )
            return blocks
        return out.text

    return _call


def build_langgraph_tools(
    sandbox: Sandbox,
    *,
    include_shell: bool = True,
    include_python: bool = False,
    include_services: bool = False,
    include_sqlite: bool = True,
    require_langchain: bool = False,
) -> list[Any]:
    """Returns LangGraph / LangChain StructuredTool instances if `langchain-core` is installed,
    or lightweight `SandboxToolDefinition` objects otherwise (unless `require_langchain=True`).
    """
    defs = build_sandbox_tool_definitions(
        sandbox,
        include_shell=include_shell,
        include_python=include_python,
        include_services=include_services,
        include_sqlite=include_sqlite,
    )
    try:
        from langchain_core.tools import StructuredTool  # type: ignore[import-not-found]
    except ImportError:
        if require_langchain:
            raise
        return defs

    wrapped: list[Any] = []
    for tool in defs:
        wrapped.append(
            StructuredTool.from_function(
                func=_make_langgraph_runner(tool),
                name=tool.name,
                description=tool.description,
                args_schema=_build_pydantic_args_schema(tool),
            )
        )
    return wrapped
