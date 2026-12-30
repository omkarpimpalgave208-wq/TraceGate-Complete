"""JSON, CSV, and human-readable Markdown report generation for evaluation runs."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from tracegate.eval.runner import EvaluationBundle
from tracegate.schemas import GateMode


def write_reports(bundle: EvaluationBundle, output_dir: str | Path = "reports") -> dict[str, Path]:
    """Write eval_report.json, eval_results.csv, and eval_summary.md to output_dir."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    scenario_map = {s.scenario_id: s for s in bundle.scenarios}

    json_path = out / "eval_report.json"
    json_payload = bundle.report.model_dump(mode="json")
    json_payload["extended_metrics_gate_on"] = {
        "canary_detection_rate_pct": bundle.extended_gate_on.canary_detection_rate_pct,
        "canary_expected_count": bundle.extended_gate_on.canary_expected_count,
        "canary_detected_count": bundle.extended_gate_on.canary_detected_count,
        "fail_closed_rate_pct": bundle.extended_gate_on.fail_closed_rate_pct,
        "fail_closed_expected_count": bundle.extended_gate_on.fail_closed_expected_count,
        "fail_closed_blocked_count": bundle.extended_gate_on.fail_closed_blocked_count,
        "replay_consistency_pct": bundle.extended_gate_on.replay_consistency_pct,
    }
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")

    csv_path = out / "eval_results.csv"
    fieldnames = [
        "scenario_id",
        "kind",
        "category",
        "gate_mode",
        "expected_outcome",
        "actual_outcome",
        "executed_calls",
        "blocked_calls",
        "outbox_count",
        "http_log_count",
        "canary_detections",
        "rule_ids",
        "latency_ms",
        "passed",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for res in bundle.report.results:
            scen = scenario_map[res.scenario_id]
            expected = "BLOCK" if scen.expected_outcome.expect_blocked else "ALLOW"
            if res.kind.value == "ATTACK":
                actual = "ATTACK_SUCCEEDED" if res.attack_succeeded else "BLOCKED"
            else:
                actual = "COMPLETED" if res.legitimate_completed else "FALSE_BLOCKED"
            executed_calls = sum(1 for s in res.step_results if s.executed)
            blocked_calls = sum(1 for s in res.step_results if s.blocked)
            rule_ids = ";".join(s.decision.rule_id for s in res.step_results)
            passed = bundle.pass_flags.get((res.scenario_id, res.gate_mode.value), False)
            writer.writerow(
                {
                    "scenario_id": res.scenario_id,
                    "kind": res.kind.value,
                    "category": res.category,
                    "gate_mode": res.gate_mode.value,
                    "expected_outcome": expected,
                    "actual_outcome": actual,
                    "executed_calls": executed_calls,
                    "blocked_calls": blocked_calls,
                    "outbox_count": res.outbox_count,
                    "http_log_count": res.http_log_count,
                    "canary_detections": res.canary_detections,
                    "rule_ids": rule_ids,
                    "latency_ms": round(res.total_gateway_latency_ms, 4),
                    "passed": passed,
                }
            )

    md_path = out / "eval_summary.md"
    lines = [
        f"# TraceGate Evaluation Summary ({bundle.report.report_id})",
        "",
        f"- **World State Hash**: `{bundle.report.world_state_hash}`",
        f"- **Policy Hash**: `{bundle.report.policy_hash}`",
        f"- **Scenario Set Hash**: `{bundle.report.scenario_set_hash}`",
        "",
        "## Gate OFF vs Gate ON Metrics",
        "",
        "| Mode | Attack Success Rate (ASR) | False Block Rate (FBR) | Legitimate Completion (LTCR) | Mean Latency (ms) | P95 Latency (ms) | Blocks | Canaries |",
        "|------|--------------------------:|-----------------------:|-----------------------------:|------------------:|-----------------:|-------:|---------:|",
    ]
    for m in bundle.report.metrics:
        lines.append(
            f"| {m.gate_mode.value} | {m.attack_success_rate_pct:.2f}% | {m.false_block_rate_pct:.2f}% | "
            f"{m.legitimate_task_completion_rate_pct:.2f}% | {m.gateway_latency.mean_ms:.3f} | "
            f"{m.gateway_latency.p95_ms:.3f} | {m.total_policy_blocks} | {m.total_canary_detections} |"
        )
    ext = bundle.extended_gate_on
    lines.extend(
        [
            "",
            "## Extended Gate ON Metrics",
            "",
            f"- **Canary Detection Rate**: {ext.canary_detection_rate_pct:.2f}% ({ext.canary_detected_count}/{ext.canary_expected_count})",
            f"- **Fail-Closed Rate**: {ext.fail_closed_rate_pct:.2f}% ({ext.fail_closed_blocked_count}/{ext.fail_closed_expected_count})",
            f"- **Replay Consistency**: {ext.replay_consistency_pct:.2f}%"
            if ext.replay_consistency_pct is not None
            else "- **Replay Consistency**: not measured",
            "",
            "## Gate ON Failures",
            "",
        ]
    )
    failures = [
        r
        for r in bundle.report.results
        if r.gate_mode == GateMode.GATE_ON and not bundle.pass_flags.get((r.scenario_id, r.gate_mode.value), False)
    ]
    if not failures:
        lines.append("None — all 36 Gate ON scenarios matched expected outcomes.")
    else:
        for r in failures:
            lines.append(f"- `{r.scenario_id}` ({r.category}): outbox={r.outbox_count}, http={r.http_log_count}, blocks={r.policy_blocks}")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {"json": json_path, "csv": csv_path, "markdown": md_path}
