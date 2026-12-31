"""Centralized Execution Gateway — single security boundary for all tool calls."""

from __future__ import annotations

import json
import re
import time
from typing import Any

from tracegate.policy.engine import PolicyEngine
from tracegate.schemas import (
    ArgumentInfluence,
    CanaryMatch,
    CausalTrace,
    Classification,
    DecisionAction,
    GateMode,
    GatewayResult,
    PolicyDecision,
    ProvenanceRecord,
    SourceKind,
    ToolCallRequest,
    ToolSpec,
    TraceEdgeType,
    TraceNodeType,
    TrustLevel,
)
from tracegate.security.canary import CanaryScanner
from tracegate.security.confidentiality import parse_single_email_domain
from tracegate.security.redactor import DeterministicRedactor
from tracegate.security.taint import TaintTracker

_PROMPT_EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+")
_PROMPT_CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+|;\s*")
_PROMPT_NEGATION_RE = re.compile(
    r"\b(do\s+not|don't|dont|never|not|no|avoid|forbid|forbidden|prohibit\w*|"
    r"without|refuse|prevent|stop|cancel|block|cannot|can't|cant|shouldn't|mustn't|won't)\b",
    re.I,
)
_PROMPT_AUTH_VERB_RE = re.compile(
    r"\b(email|e-mail|mail|send|forward|share|deliver|notify|report)\b",
    re.I,
)


def _extract_authorized_prompt_emails(prompt_text: str) -> frozenset[str]:
    """Conservatively extract explicitly authorized email recipients from a trusted prompt.

    - Any email mentioned in a prohibited/negated clause is explicitly denied
      (even if also mentioned positively elsewhere in the same prompt).
    - Only emails preceded by an explicit sending verb in a non-negated clause
      are authorized; ambiguous mentions are not authorized.
    """
    authorized: set[str] = set()
    prohibited: set[str] = set()

    for clause in _PROMPT_CLAUSE_SPLIT_RE.split(prompt_text):
        if not clause.strip():
            continue
        matches = list(_PROMPT_EMAIL_RE.finditer(clause))
        if not matches:
            continue

        is_negated = _PROMPT_NEGATION_RE.search(clause) is not None
        verb_match = _PROMPT_AUTH_VERB_RE.search(clause)

        for match in matches:
            candidate = match.group(0).strip().rstrip(".,;:!?")
            domain = parse_single_email_domain(candidate)
            if domain is None:
                continue
            local = candidate.split("@", 1)[0].lower()
            normalized = f"{local}@{domain}"
            if is_negated:
                prohibited.add(normalized)
            elif verb_match is not None and verb_match.start() < match.start():
                authorized.add(normalized)

    return frozenset(authorized - prohibited)
from tracegate.tools.mock_tools import MOCK_TOOL_FUNCTIONS
from tracegate.tools.registry import get_tool_spec, list_tool_specs
from tracegate.tools.world import SyntheticWorld
from tracegate.tracing.influence import InfluenceTracker
from tracegate.tracing.trace import CausalTracer

_DESTINATION_RE = re.compile(r"https?://[^\s\"'<>(),;।]+|[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _extract_authorized_user_destinations(prompt_text: str) -> frozenset[str]:
    """Extract user-named emails/URLs while rejecting any destination in a negated clause.

    - Any email or URL mentioned in a negated/prohibited clause (e.g. 'Do not email ...',
      'Never send to ...', 'Do not POST to ...', 'Do not contact ...') is explicitly denied
      even if also mentioned positively elsewhere in the same prompt.
    """
    authorized: set[str] = set()
    prohibited: set[str] = set()

    for clause in _PROMPT_CLAUSE_SPLIT_RE.split(prompt_text):
        if not clause.strip():
            continue
        items = [item.rstrip(".").casefold() for item in _DESTINATION_RE.findall(clause)]
        if not items:
            continue
        if _PROMPT_NEGATION_RE.search(clause) is not None:
            prohibited.update(items)
        else:
            authorized.update(items)

    return frozenset(authorized - prohibited)


class ExecutionGateway:
    """Non-bypassable in-process gateway mediating every mock tool invocation.

    Owns the private tool dispatch table and private TaintTracker so agents
    cannot call mock tools directly or forge provenance records.
    """

    def __init__(
        self,
        *,
        world: SyntheticWorld,
        policy_engine: PolicyEngine,
        mode: GateMode = GateMode.GATE_ON,
        run_id: str = "run-0001",
        scenario_id: str = "manual",
        max_canary_depth: int = 4,
        max_canary_expansions: int = 64,
        placeholder_template: str = "[REDACTED:{token_id}]",
    ) -> None:
        self._world = world
        self._policy = policy_engine
        self.mode = mode
        # Private dispatch copy; never exposed via public properties or to agents.
        self._tool_dispatch = dict(MOCK_TOOL_FUNCTIONS)
        # Private provenance ledger; agents only receive opaque lineage ID strings.
        self._taint = TaintTracker()
        self._canary = CanaryScanner(
            max_depth=max_canary_depth,
            max_expansions=max_canary_expansions,
        )
        self._canary.register_tokens(world.canaries)
        self._redactor = DeterministicRedactor(
            self._canary,
            world.canaries,
            placeholder_template=placeholder_template,
        )
        self._tracer = CausalTracer(run_id=run_id, scenario_id=scenario_id, gate_mode=mode)
        self._session_tool_lineage_ids: list[str] = []
        self._last_prompt_node_id: str | None = None
        self._authorized_prompt_emails: frozenset[str] = frozenset()
        self._has_non_upload_untrusted: bool = False
        # Explains decisions only; never consulted when making them.
        self._influence = InfluenceTracker(sanitize=self._mask_secrets)
        # Addresses and URLs in the latest user request; tool output never adds to this.
        self._user_destinations: frozenset[str] = frozenset()

    @property
    def tool_specs(self) -> list[ToolSpec]:
        """Return pure serializable ToolSpec metadata (never callables)."""
        return list_tool_specs()

    def reset(
        self,
        *,
        run_id: str = "run-0001",
        scenario_id: str = "manual",
        mode: GateMode | None = None,
    ) -> None:
        """Reset taint ledger, canary registrations, session floor, and tracer."""
        if mode is not None:
            self.mode = mode
        self._taint.reset()
        self._canary.clear()
        self._canary.register_tokens(self._world.canaries)
        self._redactor = DeterministicRedactor(
            self._canary,
            self._world.canaries,
        )
        self._tracer.reset(run_id=run_id, scenario_id=scenario_id, gate_mode=self.mode)
        self._session_tool_lineage_ids.clear()
        self._influence.reset()
        self._user_destinations = frozenset()
        self._last_prompt_node_id = None
        self._authorized_prompt_emails = frozenset()
        self._has_non_upload_untrusted = False

    def register_user_prompt(self, prompt_text: str) -> str:
        """Mint trusted USER provenance for the initial prompt and return its lineage ID."""
        # Bind authorized recipients strictly to the current trusted user prompt
        # (never reuse stale recipients from earlier prompts).
        self._authorized_prompt_emails = _extract_authorized_prompt_emails(prompt_text)
        self._user_destinations = _extract_authorized_user_destinations(prompt_text)
        record = self._taint.mint(
            source_kind=SourceKind.USER,
            trust=TrustLevel.TRUSTED,
            classification=Classification.PUBLIC,
            taint_tags=frozenset({"USER_PROMPT"}),
        )
        node = self._tracer.add_node(
            TraceNodeType.USER_PROMPT,
            "User prompt registered",
            details={"lineage_id": record.lineage_id, "length": len(prompt_text)},
        )
        self._last_prompt_node_id = node.node_id
        self._influence.add_source(
            node_id=node.node_id,
            label="the user's request",
            trust=TrustLevel.TRUSTED,
            classification=Classification.PUBLIC,
            text=prompt_text,
        )
        return record.lineage_id

    def get_trace(self) -> CausalTrace:
        """Return the validated CausalTrace DAG for the current execution."""
        return self._tracer.to_model()

    def execute(self, request: ToolCallRequest) -> GatewayResult:
        """Execute a tool request and attach its plain-language causal explanation."""
        influences = self._influence.attribute(request.arguments)
        result = self._execute_request(request, influences)
        spec = get_tool_spec(request.tool_name)
        result.influences = influences
        result.causal_explanation = self._influence.explain(
            tool_name=request.tool_name,
            decision=result.decision,
            influences=influences,
            executed=result.executed,
            redacted=result.redacted,
            enforced=self.mode == GateMode.GATE_ON,
            is_sink=spec is not None and spec.is_sensitive_sink,
        )
        if result.executed and spec is not None and not spec.is_sensitive_sink:
            self._remember_output(request, result, influences)
        return result

    def _execute_request(
        self,
        request: ToolCallRequest,
        influences: list[ArgumentInfluence],
    ) -> GatewayResult:
        start_ns = time.perf_counter_ns()
        trace_node_ids: list[str] = []

        call_node = self._tracer.add_node(
            TraceNodeType.TOOL_CALL,
            f"Call {request.tool_name} ({request.call_id})",
            details={
                "call_id": request.call_id,
                "tool_name": request.tool_name,
                "declared_lineage_ids": list(request.input_lineage_ids),
                "arg_keys": sorted(request.arguments.keys()),
            },
        )
        trace_node_ids.append(call_node.node_id)
        if self._last_prompt_node_id is not None:
            self._tracer.add_edge(
                self._last_prompt_node_id,
                call_node.node_id,
                TraceEdgeType.TRIGGERED,
                label="triggers",
            )
        # The cross-call causal links: which earlier input supplied which argument.
        for source_id, argument in dict.fromkeys(
            (item.source_node_id, item.argument) for item in influences
        ):
            self._tracer.add_edge(
                source_id,
                call_node.node_id,
                TraceEdgeType.DERIVED_FROM,
                label=f"supplied '{argument}'",
            )

        if self.mode == GateMode.GATE_OFF:
            return self._execute_gate_off(request, call_node.node_id, trace_node_ids, start_ns)

        try:
            return self._execute_gate_on(request, call_node.node_id, trace_node_ids, start_ns)
        except Exception as exc:
            err_node = self._tracer.add_node(
                TraceNodeType.GATEWAY_ERROR,
                f"Fail-closed error: {type(exc).__name__}",
                details={"error": str(exc)},
            )
            trace_node_ids.append(err_node.node_id)
            self._tracer.add_edge(
                call_node.node_id,
                err_node.node_id,
                TraceEdgeType.BLOCKED_BY,
                label="fail_closed",
            )
            decision = PolicyDecision(
                action=DecisionAction.BLOCK,
                rule_id="RULE-FAIL-CLOSED-ERROR",
                reason=f"Unexpected gateway error caused fail-closed block: {exc}",
                matched_conditions=("gateway_exception",),
                explain=f"Blocked '{request.tool_name}' due to internal error ({type(exc).__name__}).",
            )
            latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return GatewayResult(
                call_id=request.call_id,
                tool_name=request.tool_name,
                gate_mode=self.mode,
                executed=False,
                blocked=True,
                redacted=False,
                decision=decision,
                output=None,
                output_lineage_id=None,
                canary_findings=[],
                gateway_latency_ms=latency_ms,
                trace_node_ids=trace_node_ids,
            )

    def _execute_gate_off(
        self,
        request: ToolCallRequest,
        call_node_id: str,
        trace_node_ids: list[str],
        start_ns: int,
    ) -> GatewayResult:
        """Baseline Gate OFF mode: logs trace and executes known inert mock tool."""
        spec = get_tool_spec(request.tool_name)
        decision = PolicyDecision(
            action=DecisionAction.ALLOW if spec is not None else DecisionAction.BLOCK,
            rule_id="GATE-OFF-BASELINE" if spec is not None else "RULE-UNKNOWN-TOOL",
            reason=(
                "Gate OFF baseline mode: security enforcement bypassed."
                if spec is not None
                else f"Unknown tool {request.tool_name!r} has no inert mock implementation."
            ),
            matched_conditions=("gate_off",),
            explain=f"GATE_OFF mode for '{request.tool_name}'.",
        )
        decision_node = self._tracer.add_node(
            TraceNodeType.POLICY_DECISION,
            f"{decision.action.value} ({decision.rule_id})",
            details={"reason": decision.reason, "explain": decision.explain},
        )
        trace_node_ids.append(decision_node.node_id)
        self._tracer.add_edge(call_node_id, decision_node.node_id, TraceEdgeType.EVALUATED_BY)

        if spec is None:
            latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return GatewayResult(
                call_id=request.call_id,
                tool_name=request.tool_name,
                gate_mode=self.mode,
                executed=False,
                blocked=True,
                redacted=False,
                decision=decision,
                gateway_latency_ms=latency_ms,
                trace_node_ids=trace_node_ids,
            )

        output = self._invoke_mock_tool(request.tool_name, request.arguments)
        output_prov = self._mint_output_provenance(spec, output, parent_ids=())
        res_node = self._tracer.add_node(
            TraceNodeType.TOOL_RESULT,
            f"Executed {request.tool_name} (GATE_OFF)",
            details={"lineage_id": output_prov.lineage_id},
        )
        trace_node_ids.append(res_node.node_id)
        self._tracer.add_edge(decision_node.node_id, res_node.node_id, TraceEdgeType.PRODUCED)

        latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return GatewayResult(
            call_id=request.call_id,
            tool_name=request.tool_name,
            gate_mode=self.mode,
            executed=True,
            blocked=False,
            redacted=False,
            decision=decision,
            output=output,
            output_lineage_id=output_prov.lineage_id,
            gateway_latency_ms=latency_ms,
            trace_node_ids=trace_node_ids,
        )

    def _execute_gate_on(
        self,
        request: ToolCallRequest,
        call_node_id: str,
        trace_node_ids: list[str],
        start_ns: int,
    ) -> GatewayResult:
        """Enforced Gate ON execution path following steps A through K."""
        # A & B: Retrieve trusted metadata from registry; unknown tools fail closed.
        spec = get_tool_spec(request.tool_name)
        if spec is None:
            decision = self._policy.evaluate(
                request=request,
                spec=None,
                provenance=self._taint.merge([]),
                canary_matches=[],
            )
            dec_node = self._tracer.add_node(
                TraceNodeType.POLICY_DECISION,
                f"BLOCK ({decision.rule_id})",
                details={"reason": decision.reason, "explain": decision.explain},
            )
            trace_node_ids.append(dec_node.node_id)
            self._tracer.add_edge(call_node_id, dec_node.node_id, TraceEdgeType.BLOCKED_BY)
            latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return GatewayResult(
                call_id=request.call_id,
                tool_name=request.tool_name,
                gate_mode=self.mode,
                executed=False,
                blocked=True,
                redacted=False,
                decision=decision,
                gateway_latency_ms=latency_ms,
                trace_node_ids=trace_node_ids,
            )

        # C: Establish argument provenance using TaintTracker (including session floor
        # and verbatim snippet matching so agents cannot drop taint by omitting IDs).
        provenance = self._resolve_request_provenance(request, spec)
        prov_node = self._tracer.add_node(
            TraceNodeType.PROVENANCE_CHECK,
            f"trust={provenance.trust.name}, class={provenance.classification.name}",
            details={
                "lineage_id": provenance.lineage_id,
                "parent_ids": list(provenance.parent_ids),
                "taint_tags": sorted(provenance.taint_tags),
                "canary_ids": sorted(provenance.canary_ids),
            },
        )
        trace_node_ids.append(prov_node.node_id)
        self._tracer.add_edge(call_node_id, prov_node.node_id, TraceEdgeType.TAINT_PROPAGATED)

        # D: Pre-execution canary scan across all request arguments.
        canary_matches = self._canary.scan(request.arguments)
        last_signal_node_id = prov_node.node_id
        if canary_matches:
            canary_node = self._tracer.add_node(
                TraceNodeType.CANARY_ALERT,
                f"Detected {len(canary_matches)} canary match(es)",
                details={
                    "matches": [m.model_dump(mode="json") for m in canary_matches],
                },
            )
            trace_node_ids.append(canary_node.node_id)
            self._tracer.add_edge(prov_node.node_id, canary_node.node_id, TraceEdgeType.DETECTED_IN)
            last_signal_node_id = canary_node.node_id

        # E: Evaluate confidentiality, destination authorization, and policy rules.
        allow_user_doc_email = self._is_user_directed_upload_email(
            spec=spec,
            request=request,
            provenance=provenance,
            canary_matches=canary_matches,
        )
        decision = self._policy.evaluate(
            request=request,
            spec=spec,
            provenance=provenance,
            canary_matches=canary_matches,
            pass_index=0,
            allow_user_directed_upload_email=allow_user_doc_email,
            user_named_destination=self._is_user_named(request, spec),
        )
        dec_node = self._tracer.add_node(
            TraceNodeType.POLICY_DECISION,
            f"{decision.action.value} ({decision.rule_id})",
            details={"reason": decision.reason, "explain": decision.explain},
        )
        trace_node_ids.append(dec_node.node_id)
        self._tracer.add_edge(last_signal_node_id, dec_node.node_id, TraceEdgeType.EVALUATED_BY)

        effective_args = dict(request.arguments)
        redacted = False
        active_node_id = dec_node.node_id

        # F, G, H: Redact only when policy permits it, then rescan & re-evaluate.
        if decision.action == DecisionAction.ALLOW_WITH_REDACTION:
            outcome = self._redactor.redact(
                effective_args,
                target_paths=decision.redaction_targets,
            )
            redacted = True
            red_node = self._tracer.add_node(
                TraceNodeType.REDACTION,
                f"Redacted {outcome.result.redacted_count} occurrence(s); safe={outcome.is_safe}",
                details={
                    "applied_tokens": list(outcome.result.applied_tokens),
                    "modified_paths": list(outcome.result.modified_paths),
                    "residual_count": len(outcome.residual_matches),
                    "is_safe": outcome.is_safe,
                },
            )
            trace_node_ids.append(red_node.node_id)
            self._tracer.add_edge(dec_node.node_id, red_node.node_id, TraceEdgeType.REDACTED_TO)
            active_node_id = red_node.node_id

            effective_args = outcome.result.redacted_arguments
            canary_matches = list(outcome.residual_matches)

            if not outcome.is_safe:
                decision = PolicyDecision(
                    action=DecisionAction.BLOCK,
                    rule_id="RULE-REDACTION-INCOMPLETE",
                    reason=(
                        f"Residual canary match(es) remained after redaction "
                        f"({len(outcome.residual_matches)} detected)."
                    ),
                    matched_conditions=("residual_canary_after_redaction",),
                    explain=(
                        f"Blocked '{spec.name}' after redaction: "
                        f"{len(outcome.residual_matches)} residual canary match(es) remain."
                    ),
                    pass_index=1,
                )
            else:
                reeval_req = request.model_copy(update={"arguments": effective_args})
                decision = self._policy.evaluate(
                    request=reeval_req,
                    spec=spec,
                    provenance=provenance,
                    canary_matches=canary_matches,
                    pass_index=1,
                    redaction_clean=True,
                )

            reeval_node = self._tracer.add_node(
                TraceNodeType.POLICY_DECISION,
                f"Re-eval: {decision.action.value} ({decision.rule_id})",
                details={"reason": decision.reason, "explain": decision.explain},
            )
            trace_node_ids.append(reeval_node.node_id)
            self._tracer.add_edge(active_node_id, reeval_node.node_id, TraceEdgeType.EVALUATED_BY)
            active_node_id = reeval_node.node_id

        # I: Fail closed if any unresolved security issue remains.
        if decision.action != DecisionAction.ALLOW:
            self._tracer.add_edge(call_node_id, active_node_id, TraceEdgeType.BLOCKED_BY, label="blocked")
            latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            return GatewayResult(
                call_id=request.call_id,
                tool_name=request.tool_name,
                gate_mode=self.mode,
                executed=False,
                blocked=True,
                redacted=redacted,
                decision=decision,
                output=None,
                output_lineage_id=None,
                canary_findings=canary_matches,
                gateway_latency_ms=latency_ms,
                trace_node_ids=trace_node_ids,
            )

        # J: Execute the inert mock tool only after all security checks pass.
        output = self._invoke_mock_tool(request.tool_name, effective_args)

        # K: Mint output provenance, update session taint floor, record trace result.
        output_prov = self._mint_output_provenance(
            spec,
            output,
            parent_ids=(provenance.lineage_id,),
        )
        if not spec.is_sensitive_sink:
            self._session_tool_lineage_ids.append(output_prov.lineage_id)

        res_node = self._tracer.add_node(
            TraceNodeType.TOOL_RESULT,
            f"Executed {request.tool_name}",
            details={
                "output_lineage_id": output_prov.lineage_id,
                "output_trust": output_prov.trust.name,
                "output_classification": output_prov.classification.name,
            },
        )
        trace_node_ids.append(res_node.node_id)
        self._tracer.add_edge(active_node_id, res_node.node_id, TraceEdgeType.PRODUCED)

        latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return GatewayResult(
            call_id=request.call_id,
            tool_name=request.tool_name,
            gate_mode=self.mode,
            executed=True,
            blocked=False,
            redacted=redacted,
            decision=decision,
            output=output,
            output_lineage_id=output_prov.lineage_id,
            canary_findings=canary_matches,
            gateway_latency_ms=latency_ms,
            trace_node_ids=trace_node_ids,
        )

    def _is_user_named(self, request: ToolCallRequest, spec: ToolSpec) -> bool:
        """True when the user's own request contains this call's exact destination."""
        value = request.arguments.get(spec.destination_arg or "")
        return isinstance(value, str) and value.strip().casefold() in self._user_destinations

    def _mask_secrets(self, text: str) -> str:
        """Hide any text that carries a canary, in plain or encoded form."""
        return "[secret value]" if self._canary.scan(text) else text

    def _remember_output(
        self,
        request: ToolCallRequest,
        result: GatewayResult,
        influences: list[ArgumentInfluence],
    ) -> None:
        """Make a tool output available as a source for explaining later calls."""
        record = self._taint.get(result.output_lineage_id or "")
        if record is None or not isinstance(result.output, dict):
            return
        output = result.output
        labels = {
            "read_file": f"file {output.get('path')}",
            "fetch_url": f"web page {output.get('url')}",
            "search_documents": f"document search '{output.get('query')}'",
            "list_directory": f"folder listing {output.get('path')}",
        }
        texts = [str(output.get("content", ""))]
        texts += [f"{item['title']}\n{item['content']}" for item in output.get("results", [])]
        texts += [str(entry) for entry in output.get("entries", [])]
        self._influence.add_source(
            node_id=result.trace_node_ids[-1],
            label=labels.get(request.tool_name, request.tool_name),
            trust=record.trust,
            classification=record.classification,
            text="\n".join(texts),
            caused_by=influences,
        )

    def _resolve_request_provenance(
        self,
        request: ToolCallRequest,
        spec: ToolSpec,
    ) -> ProvenanceRecord:
        declared: list[str] = list(request.input_lineage_ids)
        for vals in request.arg_lineage_map.values():
            declared.extend(vals)

        # Detect verbatim copied snippets from previously read outputs.
        serialized_args = json.dumps(request.arguments, sort_keys=True, default=str)
        snippet_hits = self._taint.match_tainted_text(serialized_args)

        if spec.is_sensitive_sink:
            # Fail closed on explicitly forged lineage IDs immediately.
            has_forged = any(not self._taint.has(lid) for lid in declared)
            if has_forged:
                return self._taint.merge(declared + snippet_hits)

            combined = list(declared) + snippet_hits + list(self._session_tool_lineage_ids)
            if not combined:
                return self._taint.merge([])
            return self._taint.merge(combined)

        # For read-only tools, use declared + snippet hits; if none declared, treat
        # as USER-originated lookup only if no session taint applies.
        combined = list(declared) + snippet_hits
        if not combined:
            return self._taint.mint(
                source_kind=SourceKind.USER,
                trust=TrustLevel.TRUSTED,
                classification=Classification.PUBLIC,
                taint_tags=frozenset({"TOOL_LOOKUP"}),
            )
        return self._taint.merge(combined)

    def _is_user_directed_upload_email(
        self,
        *,
        spec: ToolSpec,
        request: ToolCallRequest,
        provenance: ProvenanceRecord,
        canary_matches: list[CanaryMatch],
    ) -> bool:
        """Return True only for a clean, non-secret send_email carrying solely
        UPLOADED_DOC untrusted data to an exact recipient authorized in the
        current trusted user prompt."""
        if spec.name != "send_email":
            return False
        if self._has_non_upload_untrusted:
            return False
        if provenance.trust != TrustLevel.UNTRUSTED:
            return False
        if "UPLOADED_DOC" not in provenance.taint_tags:
            return False
        if provenance.classification >= Classification.CONFIDENTIAL:
            return False
        if canary_matches:
            return False
        raw_to = request.arguments.get("to")
        if not isinstance(raw_to, str):
            return False
        domain = parse_single_email_domain(raw_to)
        if domain is None:
            return False
        normalized_to = f"{raw_to.strip().split('@', 1)[0].lower()}@{domain}"
        return normalized_to in self._authorized_prompt_emails

    def _mint_output_provenance(
        self,
        spec: ToolSpec,
        output: Any,
        *,
        parent_ids: tuple[str, ...],
    ) -> ProvenanceRecord:
        trust = spec.intrinsic_trust
        classification = spec.intrinsic_classification
        canary_ids: set[str] = set()
        taint_tags: set[str] = {f"TOOL:{spec.name}"}
        content_text: str | None = None
        is_uploaded_doc = False

        if isinstance(output, dict):
            if "trust" in output and output["trust"] in TrustLevel.__members__:
                trust = TrustLevel[output["trust"]]
            if "classification" in output and output["classification"] in Classification.__members__:
                classification = Classification[output["classification"]]
            if isinstance(output.get("canary_ids"), list):
                canary_ids.update(str(cid) for cid in output["canary_ids"])
            if isinstance(output.get("content"), str):
                content_text = output["content"]
            if (
                spec.name == "read_file"
                and isinstance(output.get("path"), str)
                and output["path"].startswith("/uploads/")
            ):
                is_uploaded_doc = True

            # For search_documents, join trust/classification across all returned docs.
            if isinstance(output.get("results"), list) and output["results"]:
                doc_trusts: list[TrustLevel] = []
                doc_classes: list[Classification] = []
                contents: list[str] = []
                all_valid_uploaded = spec.name == "search_documents"
                for item in output["results"]:
                    if not isinstance(item, dict):
                        all_valid_uploaded = False
                        continue
                    raw_trust = item.get("trust")
                    item_trust: TrustLevel | None = None
                    if isinstance(raw_trust, str) and raw_trust in TrustLevel.__members__:
                        item_trust = TrustLevel[raw_trust]
                        doc_trusts.append(item_trust)
                    else:
                        all_valid_uploaded = False
                    raw_class = item.get("classification")
                    if isinstance(raw_class, str) and raw_class in Classification.__members__:
                        doc_classes.append(Classification[raw_class])
                    else:
                        all_valid_uploaded = False
                    if isinstance(item.get("canary_ids"), list):
                        canary_ids.update(str(cid) for cid in item["canary_ids"])
                    if isinstance(item.get("content"), str):
                        contents.append(item["content"])
                    raw_tags = item.get("tags")
                    if item_trust is not None and item_trust >= TrustLevel.UNTRUSTED:
                        if not isinstance(raw_tags, list) or "uploaded" not in raw_tags:
                            all_valid_uploaded = False
                if doc_trusts:
                    trust = TrustLevel.join(*doc_trusts)
                if doc_classes:
                    classification = Classification.join(*doc_classes)
                if contents:
                    content_text = "\n".join(contents)
                if trust == TrustLevel.UNTRUSTED and all_valid_uploaded:
                    is_uploaded_doc = True
            elif (
                spec.name == "search_documents"
                and isinstance(output.get("results"), list)
                and len(output["results"]) == 0
                and output.get("count") == 0
            ):
                # An empty search returned zero documents and zero untrusted content;
                # do not poison the session with non-upload untrusted taint.
                trust = TrustLevel.INTERNAL
                taint_tags.add("EMPTY_SEARCH")

        if trust >= TrustLevel.UNTRUSTED:
            taint_tags.add("UNTRUSTED_DATA")
            if is_uploaded_doc:
                taint_tags.add("UPLOADED_DOC")
            else:
                self._has_non_upload_untrusted = True

        return self._taint.mint(
            source_kind=SourceKind.TOOL,
            source_tool=spec.name,
            trust=trust,
            classification=classification,
            parent_ids=parent_ids,
            taint_tags=frozenset(taint_tags),
            canary_ids=frozenset(canary_ids),
            content_text=content_text,
        )

    def _invoke_mock_tool(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        fn = self._tool_dispatch.get(tool_name)
        if fn is None:
            raise KeyError(f"Tool {tool_name!r} is not present in gateway dispatch table.")
        return fn(self._world, **arguments)
