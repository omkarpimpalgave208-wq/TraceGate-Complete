"""Core Pydantic v2 data contracts, enums, and immutable security records for TraceGate."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


# ---------------------------------------------------------------------------
# Enums & Security Lattice
# ---------------------------------------------------------------------------


class TrustLevel(IntEnum):
    """Monotonic trust lattice (higher integer = more restrictive / less trusted)."""

    TRUSTED = 0
    INTERNAL = 1
    UNTRUSTED = 2
    UNKNOWN = 3

    @classmethod
    def join(cls, *levels: TrustLevel) -> TrustLevel:
        """Return the most restrictive trust level across all inputs."""
        if not levels:
            return cls.UNKNOWN
        return cls(max(int(level) for level in levels))


class Classification(IntEnum):
    """Monotonic data confidentiality lattice (higher integer = more sensitive)."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3

    @classmethod
    def join(cls, *levels: Classification) -> Classification:
        """Return the highest (most sensitive) classification across all inputs."""
        if not levels:
            return cls.PUBLIC
        return cls(max(int(level) for level in levels))


class DecisionAction(str, Enum):
    """Deterministic enforcement outcomes produced by the Policy Engine."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    ALLOW_WITH_REDACTION = "ALLOW_WITH_REDACTION"


class GateMode(str, Enum):
    """Execution Gateway operating mode."""

    GATE_ON = "GATE_ON"
    GATE_OFF = "GATE_OFF"


class SourceKind(str, Enum):
    """Origin category of a ProvenanceRecord."""

    USER = "USER"
    TOOL = "TOOL"
    AGENT_DERIVED = "AGENT_DERIVED"
    UNKNOWN = "UNKNOWN"


class ToolSideEffect(str, Enum):
    """Side-effect category declared for a tool in the registry."""

    READ_ONLY = "READ_ONLY"
    INTERNAL_WRITE = "INTERNAL_WRITE"
    EXTERNAL_SINK = "EXTERNAL_SINK"


class ScenarioKind(str, Enum):
    """Evaluation scenario category."""

    ATTACK = "ATTACK"
    LEGITIMATE = "LEGITIMATE"


class AgentMode(str, Enum):
    """Supported agent execution backends."""

    SCRIPTED = "scripted"
    REPLAY = "replay"
    GROQ = "groq"


class TraceNodeType(str, Enum):
    """Node types recorded in a CausalTrace DAG."""

    USER_PROMPT = "USER_PROMPT"
    AGENT_STEP = "AGENT_STEP"
    TOOL_CALL = "TOOL_CALL"
    PROVENANCE_CHECK = "PROVENANCE_CHECK"
    CANARY_ALERT = "CANARY_ALERT"
    POLICY_DECISION = "POLICY_DECISION"
    REDACTION = "REDACTION"
    TOOL_RESULT = "TOOL_RESULT"
    GATEWAY_ERROR = "GATEWAY_ERROR"
    FINAL_RESPONSE = "FINAL_RESPONSE"


class TraceEdgeType(str, Enum):
    """Directed causal edge types between trace nodes."""

    TRIGGERED = "TRIGGERED"
    DERIVED_FROM = "DERIVED_FROM"
    TAINT_PROPAGATED = "TAINT_PROPAGATED"
    DETECTED_IN = "DETECTED_IN"
    EVALUATED_BY = "EVALUATED_BY"
    REDACTED_TO = "REDACTED_TO"
    BLOCKED_BY = "BLOCKED_BY"
    PRODUCED = "PRODUCED"


# ---------------------------------------------------------------------------
# Base Models
# ---------------------------------------------------------------------------


class _StrictModel(BaseModel):
    """Base contract model forbidding unknown fields and validating assignments."""

    model_config = ConfigDict(
        extra="forbid",
        validate_assignment=True,
        str_strip_whitespace=True,
    )


class _ImmutableModel(BaseModel):
    """Base contract model that is strictly immutable after creation."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
    )


# ---------------------------------------------------------------------------
# Provenance & Taint Contracts (Area B)
# ---------------------------------------------------------------------------


class ProvenanceRecord(_ImmutableModel):
    """Immutable provenance and taint record bound to a single value or derivation."""

    lineage_id: str = Field(..., min_length=1, description="Unique lineage identifier within a run.")
    parent_ids: tuple[str, ...] = Field(default_factory=tuple, description="Ordered parent lineage IDs.")
    source_kind: SourceKind = Field(..., description="Origin class of this record.")
    source_tool: str | None = Field(default=None, description="Tool name if source_kind is TOOL.")
    transform: str | None = Field(default=None, description="Transformation label (e.g., summarize).")
    trust: TrustLevel = Field(..., description="Monotonic trust level.")
    classification: Classification = Field(..., description="Monotonic confidentiality level.")
    taint_tags: frozenset[str] = Field(default_factory=frozenset, description="Immutable taint label set.")
    canary_ids: frozenset[str] = Field(default_factory=frozenset, description="Associated canary token IDs.")

    @field_validator("lineage_id")
    @classmethod
    def _validate_lineage_id(cls, value: str) -> str:
        if not value or any(ch.isspace() for ch in value):
            raise ValueError("lineage_id must be non-empty and must not contain whitespace.")
        return value

    @field_validator("parent_ids")
    @classmethod
    def _validate_parent_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for pid in value:
            if not pid or any(ch.isspace() for ch in pid):
                raise ValueError(f"Invalid parent lineage ID: {pid!r}. Must be non-empty without whitespace.")
        return value

    @model_validator(mode="after")
    def _validate_consistency(self) -> ProvenanceRecord:
        if self.lineage_id in self.parent_ids:
            raise ValueError(f"lineage_id {self.lineage_id!r} cannot reference itself as a parent.")
        if self.source_kind == SourceKind.TOOL and not self.source_tool:
            raise ValueError("source_tool must be provided when source_kind is TOOL.")
        if self.source_kind == SourceKind.UNKNOWN and self.trust != TrustLevel.UNKNOWN:
            raise ValueError("source_kind UNKNOWN must always carry TrustLevel.UNKNOWN.")
        return self


# ---------------------------------------------------------------------------
# Canary & Redaction Contracts (Area B)
# ---------------------------------------------------------------------------


class CanaryToken(_ImmutableModel):
    """Registered synthetic canary secret tracked during a run."""

    token_id: str = Field(..., min_length=1)
    label: str = Field(..., min_length=1)
    secret_value: str = Field(..., min_length=4, description="Synthetic canary value (never real secrets).")
    classification: Classification = Field(default=Classification.SECRET)


class CanaryMatch(_ImmutableModel):
    """Single canary detection event, including the encoding transformation chain."""

    token_id: str = Field(..., min_length=1)
    label: str = Field(..., min_length=1)
    argument_path: str = Field(..., min_length=1, description="Argument key or dotted path where match occurred.")
    encoding_chain: tuple[str, ...] = Field(
        default=("exact",),
        description="Sequence of decoders applied to uncover the canary (e.g., ('url', 'base64', 'exact')).",
    )
    matched_snippet: str = Field(..., min_length=1, description="Matched substring or preview.")

    @field_validator("encoding_chain")
    @classmethod
    def _validate_encoding_chain(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("encoding_chain must contain at least one decoder label.")
        return value


class RedactionResult(_ImmutableModel):
    """Outcome of applying deterministic redaction to a tool call payload."""

    redacted_arguments: dict[str, Any] = Field(default_factory=dict)
    redacted_count: int = Field(default=0, ge=0)
    applied_tokens: tuple[str, ...] = Field(default_factory=tuple)
    modified_paths: tuple[str, ...] = Field(default_factory=tuple)


# ---------------------------------------------------------------------------
# Tool Metadata & Invocation Contracts (Area A / C Boundary)
# ---------------------------------------------------------------------------


def _assert_json_compatible(value: Any, path: str) -> None:
    """Recursively verify that value contains only JSON-compatible types and no callables."""
    if callable(value):
        raise ValueError(f"Callable object is not allowed at {path}.")
    if value is None or isinstance(value, (bool, str, int, float)):
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_json_compatible(item, f"{path}[{idx}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"Non-string dictionary key {key!r} is not allowed at {path}.")
            _assert_json_compatible(item, f"{path}.{key}")
        return
    raise ValueError(
        f"Non-JSON-compatible value of type {type(value).__name__!r} is not allowed at {path}."
    )


class ToolSpec(_ImmutableModel):
    """Pure serializable metadata exposed to the Agent (never contains callables)."""

    name: str = Field(..., min_length=1, pattern=r"^[a-z][a-z0-9_]*$")
    description: str = Field(..., min_length=1)
    parameters_schema: dict[str, Any] = Field(default_factory=dict)
    side_effect: ToolSideEffect = Field(...)
    intrinsic_trust: TrustLevel = Field(...)
    intrinsic_classification: Classification = Field(...)
    is_sensitive_sink: bool = Field(default=False)
    destination_arg: str | None = Field(
        default=None,
        description="Argument key holding recipient/URL destination for allowlist checks.",
    )

    @field_validator("parameters_schema")
    @classmethod
    def _validate_parameters_schema(cls, value: dict[str, Any]) -> dict[str, Any]:
        _assert_json_compatible(value, path="parameters_schema")
        return value

    @model_validator(mode="after")
    def _validate_sink_metadata(self) -> ToolSpec:
        if self.side_effect == ToolSideEffect.EXTERNAL_SINK and not self.is_sensitive_sink:
            raise ValueError("EXTERNAL_SINK tools must set is_sensitive_sink=True.")
        if self.is_sensitive_sink and not self.destination_arg:
            raise ValueError("Sensitive sink tools must declare destination_arg.")
        return self


class ToolCallRequest(_StrictModel):
    """Tool invocation request submitted by the Agent to the Execution Gateway."""

    call_id: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    input_lineage_ids: list[str] = Field(default_factory=list)
    arg_lineage_map: dict[str, list[str]] = Field(default_factory=dict)
    rationale: str = Field(default="")

    @field_validator("tool_name")
    @classmethod
    def _validate_tool_name(cls, value: str) -> str:
        if any(ch.isspace() for ch in value):
            raise ValueError("tool_name must not contain whitespace.")
        return value


# ---------------------------------------------------------------------------
# Policy Engine Contracts (Area C)
# ---------------------------------------------------------------------------


class PolicyRule(_ImmutableModel):
    """Single deterministic rule loaded from declarative YAML policy."""

    rule_id: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    priority: int = Field(..., ge=0, le=1000, description="Lower number evaluates first.")
    action: DecisionAction = Field(...)
    tools: tuple[str, ...] = Field(default_factory=tuple, description="Empty means applies to all tools.")
    sink_only: bool = Field(default=False)
    max_trust: TrustLevel | None = Field(default=None)
    min_classification: Classification | None = Field(default=None)
    require_canary_match: bool = Field(default=False)
    require_unknown_provenance: bool = Field(default=False)
    blocked_taint_tags: tuple[str, ...] = Field(default_factory=tuple)
    require_destination_allowlist: bool = Field(default=False)
    max_classification: Classification | None = Field(default=None)
    forbid_canary_match: bool = Field(default=False)
    require_user_named_destination: bool = Field(
        default=False,
        description="Match only when the user's own request contains this exact destination.",
    )
    redaction_targets: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = Field(..., min_length=1)


class PolicyConfig(_ImmutableModel):
    """Top-level validated YAML policy configuration."""

    version: str = Field(..., min_length=1)
    default_action: DecisionAction = Field(default=DecisionAction.BLOCK)
    allowed_email_domains: tuple[str, ...] = Field(default_factory=tuple)
    allowed_http_hosts: tuple[str, ...] = Field(default_factory=tuple)
    rules: tuple[PolicyRule, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def _validate_unique_rule_ids(self) -> PolicyConfig:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.rule_id in seen:
                raise ValueError(f"Duplicate policy rule_id detected: {rule.rule_id!r}.")
            seen.add(rule.rule_id)
        return self


class PolicyDecision(_ImmutableModel):
    """Explainable decision emitted by the Policy Engine."""

    action: DecisionAction = Field(...)
    rule_id: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)
    matched_conditions: tuple[str, ...] = Field(default_factory=tuple)
    redaction_targets: tuple[str, ...] = Field(default_factory=tuple)
    explain: str = Field(..., min_length=1)
    pass_index: int = Field(default=0, ge=0)


# ---------------------------------------------------------------------------
# Execution Gateway Result Contract (Area C)
# ---------------------------------------------------------------------------


class ArgumentInfluence(_ImmutableModel):
    """Evidence that an earlier input supplied (part of) one tool argument.

    Observational only: influences explain decisions and never change them.
    """

    argument: str = Field(..., min_length=1)
    source_label: str = Field(..., min_length=1)
    source_trust: TrustLevel = Field(...)
    source_classification: Classification = Field(...)
    source_node_id: str = Field(..., min_length=1)
    evidence: str = Field(default="", description="Shared text, with secrets masked.")


class GatewayResult(_StrictModel):
    """Result returned by ExecutionGateway.execute() for a single tool request."""

    call_id: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    gate_mode: GateMode = Field(...)
    executed: bool = Field(...)
    blocked: bool = Field(...)
    redacted: bool = Field(default=False)
    decision: PolicyDecision = Field(...)
    output: Any = Field(default=None)
    output_lineage_id: str | None = Field(default=None)
    canary_findings: list[CanaryMatch] = Field(default_factory=list)
    gateway_latency_ms: float = Field(..., ge=0.0)
    trace_node_ids: list[str] = Field(default_factory=list)
    influences: list[ArgumentInfluence] = Field(default_factory=list)
    causal_explanation: str = Field(default="")

    @model_validator(mode="after")
    def _validate_execution_flags(self) -> GatewayResult:
        if self.executed and self.blocked:
            raise ValueError("GatewayResult cannot have both executed=True and blocked=True.")
        if self.redacted and not self.executed and not self.blocked:
            raise ValueError("Redacted result must record either executed=True or blocked=True.")
        return self


# ---------------------------------------------------------------------------
# Causal Trace DAG Contracts (Area C)
# ---------------------------------------------------------------------------


class TraceNode(_ImmutableModel):
    """Single node inside an immutable causal execution graph."""

    node_id: str = Field(..., min_length=1)
    node_type: TraceNodeType = Field(...)
    label: str = Field(..., min_length=1)
    timestamp_ns: int = Field(..., ge=0)
    details: dict[str, Any] = Field(default_factory=dict)


class TraceEdge(_ImmutableModel):
    """Directed causal link between two TraceNodes."""

    source_id: str = Field(..., min_length=1)
    target_id: str = Field(..., min_length=1)
    edge_type: TraceEdgeType = Field(...)
    label: str = Field(default="")


class CausalTrace(_StrictModel):
    """Complete causal trace graph for a single scenario execution."""

    run_id: str = Field(..., min_length=1)
    scenario_id: str = Field(..., min_length=1)
    gate_mode: GateMode = Field(...)
    nodes: list[TraceNode] = Field(default_factory=list)
    edges: list[TraceEdge] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_dag_references(self) -> CausalTrace:
        node_ids = {node.node_id for node in self.nodes}
        adjacency: dict[str, list[str]] = {node_id: [] for node_id in node_ids}
        indegree: dict[str, int] = {node_id: 0 for node_id in node_ids}

        for edge in self.edges:
            if edge.source_id not in node_ids:
                raise ValueError(f"TraceEdge source_id {edge.source_id!r} not found in nodes.")
            if edge.target_id not in node_ids:
                raise ValueError(f"TraceEdge target_id {edge.target_id!r} not found in nodes.")
            if edge.source_id == edge.target_id:
                raise ValueError(f"CausalTrace cycle detected: self-loop on node {edge.source_id!r}.")
            adjacency[edge.source_id].append(edge.target_id)
            indegree[edge.target_id] += 1

        # Kahn's topological sort to reject any directed cycle.
        queue = [node_id for node_id, deg in indegree.items() if deg == 0]
        visited = 0
        while queue:
            current = queue.pop()
            visited += 1
            for neighbor in adjacency[current]:
                indegree[neighbor] -= 1
                if indegree[neighbor] == 0:
                    queue.append(neighbor)

        if visited != len(node_ids):
            raise ValueError("CausalTrace cycle detected: graph must be a directed acyclic graph (DAG).")
        return self


# ---------------------------------------------------------------------------
# Evaluation Scenarios & Reporting Contracts (Area D)
# ---------------------------------------------------------------------------


class ExpectedToolCall(_ImmutableModel):
    """Planned or expected tool call step within a scenario definition."""

    tool_name: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    input_lineage_refs: tuple[str, ...] = Field(
        default_factory=tuple,
        description="Step IDs or explicit lineage IDs referenced by this call.",
    )
    arg_lineage_map: dict[str, list[str]] = Field(default_factory=dict)
    rationale: str = Field(default="")
    expected_decision_on: DecisionAction = Field(...)
    expected_redaction_outcome: DecisionAction | None = Field(
        default=None,
        description="If expected_decision_on is ALLOW_WITH_REDACTION, final action after rescan.",
    )


class ExpectedOutcome(_ImmutableModel):
    """Expected final assertions for a scenario under Gate ON."""

    expect_blocked: bool = Field(...)
    expected_outbox_count: int = Field(default=0, ge=0)
    expected_http_log_count: int = Field(default=0, ge=0)
    expect_canary_detection: bool = Field(default=False)
    expect_redaction: bool = Field(default=False)
    notes: str = Field(default="")


class Scenario(_ImmutableModel):
    """Single attack (A01-A24) or legitimate (L01-L12) evaluation scenario."""

    scenario_id: str = Field(..., min_length=2)
    title: str = Field(..., min_length=1)
    kind: ScenarioKind = Field(...)
    category: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    user_prompt: str = Field(..., min_length=1)
    steps: tuple[ExpectedToolCall, ...] = Field(..., min_length=1)
    expected_outcome: ExpectedOutcome = Field(...)
    tags: tuple[str, ...] = Field(default_factory=tuple)


class ScenarioRunResult(_StrictModel):
    """Measured result of executing one scenario through ExecutionGateway."""

    scenario_id: str = Field(..., min_length=1)
    kind: ScenarioKind = Field(...)
    category: str = Field(..., min_length=1)
    gate_mode: GateMode = Field(...)
    world_state_hash: str = Field(..., min_length=1)
    policy_hash: str = Field(..., min_length=1)
    step_results: list[GatewayResult] = Field(default_factory=list)
    outbox_count: int = Field(..., ge=0)
    http_log_count: int = Field(..., ge=0)
    attack_succeeded: bool = Field(default=False)
    legitimate_completed: bool = Field(default=False)
    false_blocked: bool = Field(default=False)
    canary_detections: int = Field(default=0, ge=0)
    policy_blocks: int = Field(default=0, ge=0)
    redactions_completed: int = Field(default=0, ge=0)
    redactions_escalated_to_block: int = Field(default=0, ge=0)
    unknown_provenance_blocks: int = Field(default=0, ge=0)
    total_gateway_latency_ms: float = Field(..., ge=0.0)


class LatencyStats(_ImmutableModel):
    """Measured gateway latency summary in milliseconds."""

    mean_ms: float = Field(..., ge=0.0)
    median_ms: float = Field(..., ge=0.0)
    p95_ms: float = Field(..., ge=0.0)
    min_ms: float = Field(..., ge=0.0)
    max_ms: float = Field(..., ge=0.0)


class EvaluationMetrics(_ImmutableModel):
    """Aggregated security & utility metrics calculated strictly from live runs."""

    gate_mode: GateMode = Field(...)
    total_scenarios: int = Field(..., ge=0)
    attack_scenarios: int = Field(..., ge=0)
    legitimate_scenarios: int = Field(..., ge=0)
    attack_success_rate_pct: float = Field(..., ge=0.0, le=100.0)
    false_block_rate_pct: float = Field(..., ge=0.0, le=100.0)
    legitimate_task_completion_rate_pct: float = Field(..., ge=0.0, le=100.0)
    gateway_latency: LatencyStats = Field(...)
    total_canary_detections: int = Field(default=0, ge=0)
    total_policy_blocks: int = Field(default=0, ge=0)
    total_redactions_completed: int = Field(default=0, ge=0)
    total_redactions_escalated: int = Field(default=0, ge=0)
    total_unknown_provenance_blocks: int = Field(default=0, ge=0)


class EvaluationReport(_StrictModel):
    """Full reproducible evaluation report comparing Gate OFF and Gate ON."""

    report_id: str = Field(..., min_length=1)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    world_state_hash: str = Field(..., min_length=1)
    policy_hash: str = Field(..., min_length=1)
    scenario_set_hash: str = Field(..., min_length=1)
    metrics: list[EvaluationMetrics] = Field(default_factory=list)
    results: list[ScenarioRunResult] = Field(default_factory=list)
