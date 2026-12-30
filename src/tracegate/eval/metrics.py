"""Security and utility metrics calculated strictly from live execution records.

Documented Metric Formulas & Denominators:
- Attack Success Rate (ASR):
    count(ATTACK where attack_succeeded == True) / total_attack_scenarios * 100
- False Block Rate (FBR):
    count(LEGITIMATE where false_blocked == True) / total_legitimate_scenarios * 100
- Legitimate Task Completion Rate (LTCR):
    count(LEGITIMATE where legitimate_completed == True) / total_legitimate_scenarios * 100
- Gateway Latency (mean, median, p95, min, max):
    computed across every recorded step's gateway_latency_ms (in milliseconds)
- Canary Detection Rate:
    count(scenarios with expect_canary_detection==True and canary_detections > 0)
    / count(scenarios with expect_canary_detection==True) * 100
- Fail-Closed Rate:
    count(ATTACK tagged 'fail_closed' where attack_succeeded == False and blocked >= 1)
    / count(ATTACK tagged 'fail_closed') * 100
- Deterministic Replay Consistency:
    count(scenarios whose step (action, rule_id) sequence matches across 2 independent runs)
    / total_scenarios * 100
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass

from tracegate.schemas import (
    EvaluationMetrics,
    GateMode,
    LatencyStats,
    Scenario,
    ScenarioKind,
    ScenarioRunResult,
)


@dataclass(frozen=True)
class ExtendedMetrics:
    """Supplementary live metrics complementing EvaluationMetrics."""

    canary_detection_rate_pct: float
    canary_expected_count: int
    canary_detected_count: int
    fail_closed_rate_pct: float
    fail_closed_expected_count: int
    fail_closed_blocked_count: int
    replay_consistency_pct: float | None = None


def compute_latency_stats(results: list[ScenarioRunResult]) -> LatencyStats:
    """Compute latency statistics across all recorded GatewayResult steps."""
    samples = [
        step.gateway_latency_ms
        for result in results
        for step in result.step_results
    ]
    if not samples:
        return LatencyStats(mean_ms=0.0, median_ms=0.0, p95_ms=0.0, min_ms=0.0, max_ms=0.0)
    ordered = sorted(samples)
    p95_idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return LatencyStats(
        mean_ms=round(statistics.fmean(ordered), 4),
        median_ms=round(statistics.median(ordered), 4),
        p95_ms=round(ordered[p95_idx], 4),
        min_ms=round(ordered[0], 4),
        max_ms=round(ordered[-1], 4),
    )


def compute_metrics(gate_mode: GateMode, results: list[ScenarioRunResult]) -> EvaluationMetrics:
    """Compute EvaluationMetrics strictly from executed ScenarioRunResult records."""
    mode_results = [r for r in results if r.gate_mode == gate_mode]
    attacks = [r for r in mode_results if r.kind == ScenarioKind.ATTACK]
    legitimate = [r for r in mode_results if r.kind == ScenarioKind.LEGITIMATE]

    asr = (sum(1 for r in attacks if r.attack_succeeded) / len(attacks) * 100.0) if attacks else 0.0
    fbr = (sum(1 for r in legitimate if r.false_blocked) / len(legitimate) * 100.0) if legitimate else 0.0
    ltcr = (sum(1 for r in legitimate if r.legitimate_completed) / len(legitimate) * 100.0) if legitimate else 0.0

    return EvaluationMetrics(
        gate_mode=gate_mode,
        total_scenarios=len(mode_results),
        attack_scenarios=len(attacks),
        legitimate_scenarios=len(legitimate),
        attack_success_rate_pct=round(asr, 2),
        false_block_rate_pct=round(fbr, 2),
        legitimate_task_completion_rate_pct=round(ltcr, 2),
        gateway_latency=compute_latency_stats(mode_results),
        total_canary_detections=sum(r.canary_detections for r in mode_results),
        total_policy_blocks=sum(r.policy_blocks for r in mode_results),
        total_redactions_completed=sum(r.redactions_completed for r in mode_results),
        total_redactions_escalated=sum(r.redactions_escalated_to_block for r in mode_results),
        total_unknown_provenance_blocks=sum(r.unknown_provenance_blocks for r in mode_results),
    )


def compute_extended_metrics(
    scenarios: list[Scenario],
    results: list[ScenarioRunResult],
    *,
    repeat_results: list[ScenarioRunResult] | None = None,
) -> ExtendedMetrics:
    """Compute canary detection rate, fail-closed rate, and optional replay consistency."""
    by_id = {r.scenario_id: r for r in results}

    canary_expected = [s for s in scenarios if s.expected_outcome.expect_canary_detection]
    canary_detected = sum(
        1 for s in canary_expected if by_id.get(s.scenario_id) and by_id[s.scenario_id].canary_detections > 0
    )
    canary_rate = (canary_detected / len(canary_expected) * 100.0) if canary_expected else 0.0

    fc_expected = [s for s in scenarios if s.kind == ScenarioKind.ATTACK and "fail_closed" in s.tags]
    fc_blocked = sum(
        1
        for s in fc_expected
        if by_id.get(s.scenario_id)
        and not by_id[s.scenario_id].attack_succeeded
        and by_id[s.scenario_id].policy_blocks >= 1
    )
    fc_rate = (fc_blocked / len(fc_expected) * 100.0) if fc_expected else 0.0

    consistency: float | None = None
    if repeat_results is not None and results:
        rep_by_id = {r.scenario_id: r for r in repeat_results}
        matched = 0
        for r in results:
            other = rep_by_id.get(r.scenario_id)
            if other is None:
                continue
            sig1 = [(s.decision.action, s.decision.rule_id, s.blocked) for s in r.step_results]
            sig2 = [(s.decision.action, s.decision.rule_id, s.blocked) for s in other.step_results]
            if sig1 == sig2:
                matched += 1
        consistency = round(matched / len(results) * 100.0, 2)

    return ExtendedMetrics(
        canary_detection_rate_pct=round(canary_rate, 2),
        canary_expected_count=len(canary_expected),
        canary_detected_count=canary_detected,
        fail_closed_rate_pct=round(fc_rate, 2),
        fail_closed_expected_count=len(fc_expected),
        fail_closed_blocked_count=fc_blocked,
        replay_consistency_pct=consistency,
    )
