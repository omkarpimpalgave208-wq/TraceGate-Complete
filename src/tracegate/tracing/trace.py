"""Causal execution trace DAG builder and JSON serializer."""

from __future__ import annotations

import json
import time
from typing import Any

from tracegate.schemas import (
    CausalTrace,
    GateMode,
    TraceEdge,
    TraceEdgeType,
    TraceNode,
    TraceNodeType,
)


class CausalTracer:
    """Records gateway execution events as a validated Directed Acyclic Graph."""

    def __init__(self, *, run_id: str, scenario_id: str, gate_mode: GateMode) -> None:
        self.run_id = run_id
        self.scenario_id = scenario_id
        self.gate_mode = gate_mode
        self._nodes: list[TraceNode] = []
        self._edges: list[TraceEdge] = []
        self._counter: int = 0

    def reset(self, *, run_id: str | None = None, scenario_id: str | None = None, gate_mode: GateMode | None = None) -> None:
        """Reset nodes, edges, and counter for a new execution."""
        if run_id is not None:
            self.run_id = run_id
        if scenario_id is not None:
            self.scenario_id = scenario_id
        if gate_mode is not None:
            self.gate_mode = gate_mode
        self._nodes.clear()
        self._edges.clear()
        self._counter = 0

    def add_node(
        self,
        node_type: TraceNodeType,
        label: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> TraceNode:
        """Append a new immutable TraceNode and return it."""
        self._counter += 1
        node = TraceNode(
            node_id=f"n{self._counter:04d}",
            node_type=node_type,
            label=label,
            timestamp_ns=time.perf_counter_ns(),
            details=details or {},
        )
        self._nodes.append(node)
        return node

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        edge_type: TraceEdgeType,
        *,
        label: str = "",
    ) -> TraceEdge:
        """Append a directed causal edge between two existing nodes."""
        edge = TraceEdge(
            source_id=source_id,
            target_id=target_id,
            edge_type=edge_type,
            label=label,
        )
        self._edges.append(edge)
        return edge

    def to_model(self) -> CausalTrace:
        """Build and validate a CausalTrace DAG (enforces no dangling edges or cycles)."""
        return CausalTrace(
            run_id=self.run_id,
            scenario_id=self.scenario_id,
            gate_mode=self.gate_mode,
            nodes=list(self._nodes),
            edges=list(self._edges),
        )

    def to_json(self, *, indent: int = 2) -> str:
        """Serialize the validated CausalTrace DAG to JSON."""
        return json.dumps(self.to_model().model_dump(mode="json"), indent=indent)
