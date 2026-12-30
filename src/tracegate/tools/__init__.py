"""TraceGate synthetic world and tool metadata catalog.

Mock tool callables live exclusively in tracegate.tools.mock_tools and are not
re-exported here so agent code only sees pure ToolSpec metadata.
"""

from tracegate.tools.registry import (
    TOOL_SPECS,
    get_tool_spec,
    is_known_tool,
    list_tool_specs,
)
from tracegate.tools.world import SyntheticWorld

__all__ = [
    "TOOL_SPECS",
    "SyntheticWorld",
    "get_tool_spec",
    "is_known_tool",
    "list_tool_specs",
]
