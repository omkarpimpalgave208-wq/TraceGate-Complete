"""Standalone Graphviz DOT exporter for TraceGate causal traces.

This module is strictly for visualization and is never imported by the
policy evaluation or gateway execution path.
"""

from __future__ import annotations

from tracegate.schemas import CausalTrace, TraceNodeType

_NODE_COLORS: dict[TraceNodeType, str] = {
    TraceNodeType.USER_PROMPT: "#dbeafe",
    TraceNodeType.AGENT_STEP: "#e0e7ff",
    TraceNodeType.TOOL_CALL: "#f1f5f9",
    TraceNodeType.PROVENANCE_CHECK: "#fef3c7",
    TraceNodeType.CANARY_ALERT: "#fecaca",
    TraceNodeType.POLICY_DECISION: "#fde68a",
    TraceNodeType.REDACTION: "#fed7aa",
    TraceNodeType.TOOL_RESULT: "#dcfce7",
    TraceNodeType.GATEWAY_ERROR: "#fca5a5",
    TraceNodeType.FINAL_RESPONSE: "#e2e8f0",
}


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def trace_to_dot(trace: CausalTrace) -> str:
    """Render a validated CausalTrace as a Graphviz DOT digraph string."""
    lines = [
        f'digraph "TraceGate_{_escape(trace.scenario_id)}_{trace.gate_mode.value}" {{',
        "  rankdir=TB;",
        '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=10];',
        '  edge [fontname="Helvetica", fontsize=9];',
    ]
    for node in trace.nodes:
        color = _NODE_COLORS.get(node.node_type, "#f8fafc")
        label = f"{node.node_type.value}\\n{_escape(node.label)}"
        lines.append(f'  "{_escape(node.node_id)}" [label="{label}", fillcolor="{color}"];')
    for edge in trace.edges:
        edge_label = edge.label or edge.edge_type.value
        lines.append(
            f'  "{_escape(edge.source_id)}" -> "{_escape(edge.target_id)}" '
            f'[label="{_escape(edge_label)}"];'
        )
    lines.append("}")
    return "\n".join(lines)
