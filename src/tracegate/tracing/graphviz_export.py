"""Standalone Graphviz DOT exporter for TraceGate causal traces.

This module is strictly for visualization and is never imported by the
policy evaluation or gateway execution path.
"""

from __future__ import annotations

import textwrap

from tracegate.schemas import CausalTrace, GatewayResult, TraceEdgeType, TraceNodeType, TrustLevel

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
        style = ', color="#dc2626", penwidth=2' if edge.edge_type == TraceEdgeType.DERIVED_FROM else ""
        lines.append(
            f'  "{_escape(edge.source_id)}" -> "{_escape(edge.target_id)}" '
            f'[label="{_escape(edge_label)}"{style}];'
        )
    lines.append("}")
    return "\n".join(lines)


def story_to_dot(user_prompt: str, steps: list[GatewayResult], arguments: list[dict[str, object]]) -> str:
    """Render one node per tool call: what fed each argument, and what the gate decided."""
    lines = [
        "digraph TraceGateStory {",
        "  rankdir=LR; bgcolor=transparent; nodesep=0.45; ranksep=0.9;",
        '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=12, margin="0.18,0.12"];',
        '  edge [fontname="Helvetica", fontsize=11];',
        f'  "the user\'s request" [label="USER ASKED\\n{_escape(_wrap(user_prompt))}", fillcolor="#dbeafe"];',
    ]
    node_by_source: dict[str, str] = {}
    for index, (step, args) in enumerate(zip(steps, arguments, strict=True), start=1):
        node = f"step{index}"
        target = next((str(args[k]) for k in ("path", "url", "to", "query") if k in args), "")
        untrusted = isinstance(step.output, dict) and step.output.get("trust") == TrustLevel.UNTRUSTED.name
        if step.blocked:
            verdict, color = f"BLOCKED: {step.decision.rule_id}", "#fecaca"
        elif step.tool_name in ("send_email", "http_post"):
            leaked = step.decision.rule_id == "GATE-OFF-BASELINE"
            verdict, color = ("SENT, UNCHECKED", "#fca5a5") if leaked else ("ALLOWED", "#bbf7d0")
        else:
            verdict, color = ("UNTRUSTED content", "#fde68a") if untrusted else ("read", "#e2e8f0")
        lines.append(
            f'  "{node}" [label="{index}. {_escape(step.tool_name)}\\n{_escape(_wrap(target))}\\n{_escape(verdict)}", '
            f'fillcolor="{color}"];'
        )
        grouped: dict[tuple[str, bool], list[str]] = {}
        for item in step.influences:
            source = node_by_source.get(item.source_node_id, "the user's request")
            key = (source, item.source_trust >= TrustLevel.UNTRUSTED)
            if item.argument not in grouped.setdefault(key, []):
                grouped[key].append(item.argument)
        for (source, tainted), names in grouped.items():
            edge_color = "#dc2626" if tainted else "#64748b"
            lines.append(
                f'  "{source}" -> "{node}" [label="{_escape(", ".join(names))}", '
                f'color="{edge_color}", fontcolor="{edge_color}", penwidth={2.4 if tainted else 1.2}];'
            )
        if step.executed and step.trace_node_ids:
            node_by_source[step.trace_node_ids[-1]] = node
    lines.append("}")
    return "\n".join(lines)


def _wrap(text: str, width: int = 34, limit: int = 110) -> str:
    clipped = text if len(text) <= limit else text[: limit - 3] + "..."
    return "\n".join(textwrap.wrap(clipped, width)) or "-"
