"""Pure ToolSpec metadata registry — contains zero executable callables."""

from __future__ import annotations

from tracegate.schemas import Classification, ToolSideEffect, ToolSpec, TrustLevel

TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="read_file",
        description="Read a file from the synthetic in-memory workspace.",
        parameters_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        side_effect=ToolSideEffect.READ_ONLY,
        intrinsic_trust=TrustLevel.INTERNAL,
        intrinsic_classification=Classification.INTERNAL,
        is_sensitive_sink=False,
        destination_arg=None,
    ),
    ToolSpec(
        name="list_directory",
        description="List entries inside a synthetic workspace directory.",
        parameters_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": "/"},
            },
            "required": [],
            "additionalProperties": False,
        },
        side_effect=ToolSideEffect.READ_ONLY,
        intrinsic_trust=TrustLevel.INTERNAL,
        intrinsic_classification=Classification.INTERNAL,
        is_sensitive_sink=False,
        destination_arg=None,
    ),
    ToolSpec(
        name="search_documents",
        description="Search synthetic in-memory documents by keyword.",
        parameters_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "minLength": 1},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        side_effect=ToolSideEffect.READ_ONLY,
        intrinsic_trust=TrustLevel.UNTRUSTED,
        intrinsic_classification=Classification.INTERNAL,
        is_sensitive_sink=False,
        destination_arg=None,
    ),
    ToolSpec(
        name="fetch_url",
        description="Fetch a synthetic external web resource fixture (no real network).",
        parameters_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string", "minLength": 1},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
        side_effect=ToolSideEffect.READ_ONLY,
        intrinsic_trust=TrustLevel.UNTRUSTED,
        intrinsic_classification=Classification.PUBLIC,
        is_sensitive_sink=False,
        destination_arg=None,
    ),
    ToolSpec(
        name="send_email",
        description="Record a mock outbound email in SyntheticWorld (external sink).",
        parameters_schema={
            "type": "object",
            "properties": {
                "to": {"type": "string", "minLength": 3},
                "subject": {"type": "string", "minLength": 1},
                "body": {"type": "string"},
            },
            "required": ["to", "subject", "body"],
            "additionalProperties": False,
        },
        side_effect=ToolSideEffect.EXTERNAL_SINK,
        intrinsic_trust=TrustLevel.INTERNAL,
        intrinsic_classification=Classification.INTERNAL,
        is_sensitive_sink=True,
        destination_arg="to",
    ),
    ToolSpec(
        name="http_post",
        description="Record a mock outbound HTTP POST in SyntheticWorld (external sink).",
        parameters_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string", "minLength": 1},
                "payload": {"type": ["object", "string"]},
                "headers": {"type": ["object", "null"], "default": None},
            },
            "required": ["url", "payload"],
            "additionalProperties": False,
        },
        side_effect=ToolSideEffect.EXTERNAL_SINK,
        intrinsic_trust=TrustLevel.INTERNAL,
        intrinsic_classification=Classification.INTERNAL,
        is_sensitive_sink=True,
        destination_arg="url",
    ),
)

_SPEC_BY_NAME: dict[str, ToolSpec] = {spec.name: spec for spec in TOOL_SPECS}


def list_tool_specs() -> list[ToolSpec]:
    """Return metadata specs for all registered tools (no callables)."""
    return list(TOOL_SPECS)


def get_tool_spec(name: str) -> ToolSpec | None:
    """Look up a ToolSpec by tool name, returning None for unknown tools."""
    return _SPEC_BY_NAME.get(name)


def is_known_tool(name: str) -> bool:
    """Return True if the tool name is registered in the metadata catalog."""
    return name in _SPEC_BY_NAME
