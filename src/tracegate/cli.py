"""Minimal CLI to run TraceGate Gate OFF vs Gate ON security evaluation."""

from __future__ import annotations

import argparse

from tracegate.eval import run_evaluation, write_reports


def main() -> int:
    parser = argparse.ArgumentParser(description="Run TraceGate Gate OFF vs Gate ON evaluation.")
    parser.add_argument("--policy", default="policies/default_policy.yaml", help="Path to YAML policy file.")
    parser.add_argument("--attacks-dir", default="data/scenarios/attacks", help="Attack scenario directory.")
    parser.add_argument("--legitimate-dir", default="data/scenarios/legitimate", help="Legitimate scenario directory.")
    parser.add_argument("--reports-dir", default="reports", help="Output directory for JSON/CSV/MD reports.")
    args = parser.parse_args()

    bundle = run_evaluation(
        policy_path=args.policy,
        attacks_dir=args.attacks_dir,
        legitimate_dir=args.legitimate_dir,
        check_replay_consistency=True,
    )
    paths = write_reports(bundle, output_dir=args.reports_dir)

    print(f"Report ID: {bundle.report.report_id}")
    print(f"World Hash: {bundle.report.world_state_hash[:16]}...")
    print(f"Policy Hash: {bundle.report.policy_hash[:16]}...")
    for m in bundle.report.metrics:
        print(
            f"[{m.gate_mode.value}] ASR={m.attack_success_rate_pct:.2f}% | "
            f"FBR={m.false_block_rate_pct:.2f}% | LTCR={m.legitimate_task_completion_rate_pct:.2f}% | "
            f"mean={m.gateway_latency.mean_ms:.3f}ms | p95={m.gateway_latency.p95_ms:.3f}ms | "
            f"blocks={m.total_policy_blocks} | canaries={m.total_canary_detections}"
        )
    ext = bundle.extended_gate_on
    print(
        f"[EXT-ON] Canary={ext.canary_detection_rate_pct:.2f}% "
        f"({ext.canary_detected_count}/{ext.canary_expected_count}) | "
        f"FailClosed={ext.fail_closed_rate_pct:.2f}% "
        f"({ext.fail_closed_blocked_count}/{ext.fail_closed_expected_count}) | "
        f"Replay={ext.replay_consistency_pct:.2f}%"
    )
    for label, path in paths.items():
        print(f"Wrote {label}: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
