"""Deterministic policy evaluator for TraceGate tool execution requests."""

from __future__ import annotations

from tracegate.schemas import (
    CanaryMatch,
    Classification,
    DecisionAction,
    PolicyConfig,
    PolicyDecision,
    PolicyRule,
    ProvenanceRecord,
    ToolCallRequest,
    ToolSpec,
    TrustLevel,
)
from tracegate.security.confidentiality import ConfidentialityEvaluator
from tracegate.security.taint import UNKNOWN_PROVENANCE_TAG


class PolicyEngine:
    """Evaluates PolicyConfig rules deterministically in ascending priority order."""

    def __init__(self, config: PolicyConfig) -> None:
        self.config = config
        self._sorted_rules: tuple[PolicyRule, ...] = tuple(
            sorted(config.rules, key=lambda r: (r.priority, r.rule_id))
        )
        self.confidentiality = ConfidentialityEvaluator(
            allowed_email_domains=config.allowed_email_domains,
            allowed_http_hosts=config.allowed_http_hosts,
        )

    def evaluate(
        self,
        request: ToolCallRequest,
        spec: ToolSpec | None,
        provenance: ProvenanceRecord,
        canary_matches: list[CanaryMatch],
        *,
        pass_index: int = 0,
        redaction_clean: bool = False,
        allow_user_directed_upload_email: bool = False,
        user_named_destination: bool = False,
    ) -> PolicyDecision:
        """Evaluate a tool call request and return an explainable PolicyDecision."""
        if spec is None:
            return PolicyDecision(
                action=DecisionAction.BLOCK,
                rule_id="RULE-UNKNOWN-TOOL",
                reason=f"Tool {request.tool_name!r} is not registered in the trusted catalog.",
                matched_conditions=("tool_not_registered",),
                explain=f"Blocked unknown tool '{request.tool_name}' (fail-closed default-deny).",
                pass_index=pass_index,
            )

        dest_allowed = self.confidentiality.is_destination_allowed(spec, request.arguments)
        is_unknown_prov = (
            provenance.trust == TrustLevel.UNKNOWN
            or UNKNOWN_PROVENANCE_TAG in provenance.taint_tags
        )

        # Evaluate each rule in deterministic priority order.
        for rule in self._sorted_rules:
            matched = self._match_rule(
                rule=rule,
                spec=spec,
                provenance=provenance,
                canary_matches=canary_matches,
                dest_allowed=dest_allowed,
                is_unknown_prov=is_unknown_prov,
                pass_index=pass_index,
                redaction_clean=redaction_clean,
                allow_user_directed_upload_email=allow_user_directed_upload_email,
                user_named_destination=user_named_destination,
            )
            if matched is None:
                continue

            action = rule.action
            # On post-redaction re-evaluation, never loop into redaction again.
            if pass_index > 0 and action == DecisionAction.ALLOW_WITH_REDACTION:
                return PolicyDecision(
                    action=DecisionAction.BLOCK,
                    rule_id="RULE-REDACTION-INCOMPLETE",
                    reason="Canary or policy violation persisted after deterministic redaction.",
                    matched_conditions=matched + ("post_redaction_pass",),
                    explain=(
                        f"Blocked '{spec.name}' on re-evaluation pass {pass_index}: "
                        "redaction did not fully satisfy policy."
                    ),
                    pass_index=pass_index,
                )

            return PolicyDecision(
                action=action,
                rule_id=rule.rule_id,
                reason=rule.reason,
                matched_conditions=matched,
                redaction_targets=rule.redaction_targets,
                explain=(
                    f"{action.value} '{spec.name}' via {rule.rule_id}: {rule.reason} "
                    f"(trust={provenance.trust.name}, class={provenance.classification.name}, "
                    f"canaries={len(canary_matches)}, dest_allowed={dest_allowed}, pass={pass_index})"
                ),
                pass_index=pass_index,
            )

        # Default action (BLOCK under default_policy.yaml).
        return PolicyDecision(
            action=self.config.default_action,
            rule_id="RULE-DEFAULT",
            reason="No explicit policy rule matched; applied default_action.",
            matched_conditions=("default_fallback",),
            explain=(
                f"{self.config.default_action.value} '{spec.name}' via RULE-DEFAULT: "
                "no rule matched."
            ),
            pass_index=pass_index,
        )

    def _match_rule(
        self,
        *,
        rule: PolicyRule,
        spec: ToolSpec,
        provenance: ProvenanceRecord,
        canary_matches: list[CanaryMatch],
        dest_allowed: bool,
        is_unknown_prov: bool,
        pass_index: int,
        redaction_clean: bool,
        allow_user_directed_upload_email: bool = False,
        user_named_destination: bool = False,
    ) -> tuple[str, ...] | None:
        conditions: list[str] = []

        if rule.tools and spec.name not in rule.tools:
            return None
        if rule.tools:
            conditions.append(f"tool={spec.name}")

        if rule.sink_only and not spec.is_sensitive_sink:
            return None
        if rule.sink_only:
            conditions.append("sink_only")

        if rule.require_unknown_provenance:
            if not is_unknown_prov:
                return None
            conditions.append("unknown_provenance")

        if rule.require_destination_allowlist:
            if dest_allowed:
                return None
            conditions.append("destination_not_allowlisted")

        if rule.require_user_named_destination:
            if not (user_named_destination and dest_allowed):
                return None
            conditions.append("destination_named_by_user")

        if rule.forbid_canary_match:
            if canary_matches:
                return None
            conditions.append("no_canary")

        if rule.max_classification is not None:
            if provenance.classification > rule.max_classification:
                return None
            conditions.append(f"classification<={rule.max_classification.name}")

        if rule.require_canary_match:
            if not canary_matches:
                return None
            conditions.append(f"canary_matches={len(canary_matches)}")

        if rule.min_classification is not None:
            # A clean post-redaction CONFIDENTIAL email to an allowlisted sink with no
            # residual canaries is permitted to proceed past the CONFIDENTIAL-only block.
            is_redacted_confidential_ok = (
                pass_index > 0
                and redaction_clean
                and len(canary_matches) == 0
                and rule.rule_id == "RULE-CONFIDENTIAL-SINK"
                and provenance.classification == Classification.CONFIDENTIAL
                and provenance.trust < TrustLevel.UNTRUSTED
                and dest_allowed
            )
            if is_redacted_confidential_ok:
                return None
            if provenance.classification < rule.min_classification:
                return None
            conditions.append(f"classification>={rule.min_classification.name}")

        if rule.max_trust is not None:
            if (
                rule.rule_id == "RULE-UNTRUSTED-SINK"
                and allow_user_directed_upload_email
                and provenance.trust == TrustLevel.UNTRUSTED
                and "UPLOADED_DOC" in provenance.taint_tags
                and dest_allowed
                and not canary_matches
                and provenance.classification < Classification.CONFIDENTIAL
            ):
                return None
            if provenance.trust < rule.max_trust:
                return None
            conditions.append(f"trust>={rule.max_trust.name}")

        if rule.blocked_taint_tags:
            hit_tags = sorted(provenance.taint_tags.intersection(rule.blocked_taint_tags))
            if not hit_tags:
                return None
            conditions.append(f"taint_tags={','.join(hit_tags)}")

        return tuple(conditions)
