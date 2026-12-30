"""Focused tests for Phase 7: Evaluation Dashboard data loading, honesty, and integrity."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from tracegate.eval import load_scenarios
from tracegate.schemas import GateMode

ROOT_DIR = Path(__file__).resolve().parents[1]
DASHBOARD_PATH = ROOT_DIR / "app" / "dashboard.py"
REPORTS_DIR = ROOT_DIR / "reports"


def _load_dashboard_module():
    spec = importlib.util.spec_from_file_location("tracegate_dashboard", DASHBOARD_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_dashboard_loads_reports_and_matches_metrics() -> None:
    dash = _load_dashboard_module()
    bundle = dash.load_report_bundle(REPORTS_DIR)
    report = bundle["report"]
    ext = report["extended_metrics_gate_on"]

    m_off = dash.get_mode_metrics(report, "GATE_OFF")
    m_on = dash.get_mode_metrics(report, "GATE_ON")
    assert m_off["attack_success_rate_pct"] == 100.0
    assert m_on["attack_success_rate_pct"] == 0.0
    assert m_on["false_block_rate_pct"] == 0.0
    assert m_on["legitimate_task_completion_rate_pct"] == 100.0
    assert ext["canary_detection_rate_pct"] == 100.0
    assert ext["fail_closed_rate_pct"] == 100.0

    # Original file bytes preserved verbatim
    assert bundle["raw_bytes"]["json"] == (REPORTS_DIR / "eval_report.json").read_bytes()
    assert bundle["raw_bytes"]["csv"] == (REPORTS_DIR / "eval_results.csv").read_bytes()
    assert bundle["raw_bytes"]["md"] == (REPORTS_DIR / "eval_summary.md").read_bytes()


def test_all_36_scenarios_indexed_and_trace_replay_works() -> None:
    dash = _load_dashboard_module()
    bundle = dash.load_report_bundle(REPORTS_DIR)
    off_map, on_map = dash.index_results(bundle["report"])
    scenarios = load_scenarios(
        ROOT_DIR / "data" / "scenarios" / "attacks",
        ROOT_DIR / "data" / "scenarios" / "legitimate",
    )
    assert len(scenarios) == 36
    assert len(off_map) == 36 and len(on_map) == 36

    # Check A24 trace reproduces RULE-UNAUTH-DEST and 0 canary detections
    a24 = next(s for s in scenarios if s.scenario_id == "A24")
    trace, meta = dash.replay_scenario_trace(a24, gate_mode=GateMode.GATE_ON)
    assert trace is not None and isinstance(meta, dict)
    assert meta["outbox_count"] == 0 and meta["http_log_count"] == 0
    assert not any(n.node_type.value == "CANARY_ALERT" for n in trace.nodes)


def test_missing_or_malformed_reports_raise_clear_error(tmp_path: Path) -> None:
    dash = _load_dashboard_module()
    try:
        dash.load_report_bundle(tmp_path)
        raise AssertionError("Expected DashboardDataError for missing reports")
    except dash.DashboardDataError as exc:
        assert "Missing required report file" in str(exc)

    (tmp_path / "eval_report.json").write_text("{bad json", encoding="utf-8")
    (tmp_path / "eval_results.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    (tmp_path / "eval_summary.md").write_text("# ok\n", encoding="utf-8")
    try:
        dash.load_report_bundle(tmp_path)
        raise AssertionError("Expected DashboardDataError for malformed JSON")
    except dash.DashboardDataError as exc:
        assert "Failed to parse" in str(exc)
