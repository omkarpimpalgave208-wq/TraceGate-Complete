"""Live Attack Demo: the same agent and the same injected text, with the gate off and on."""

from __future__ import annotations

import html
import os
import sys
from dataclasses import replace
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
for entry in (ROOT_DIR / "src", ROOT_DIR / "app"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

from dashboard import (  # noqa: E402
    _DASH_CSS,
    _HERO_GLOBE_SVG,
    _HERO_GREEN_SHIELD_SVG,
    _ICON_BOT,
    _ICON_CHECK_SM,
    _ICON_SCALE,
    _ICON_SHIELD_ALERT,
    _ICON_SHIELD_OK,
    _html,
    _render_sidebar,
)

from tracegate.eval.live import LiveCase, LiveRun, load_cases, run_case  # noqa: E402
from tracegate.policy import PolicyEngine, load_policy  # noqa: E402
from tracegate.schemas import GateMode  # noqa: E402
from tracegate.tracing import story_to_dot, trace_to_dot  # noqa: E402

POLICY_PATH = ROOT_DIR / "policies" / "default_policy.yaml"
LIVE_DIR = ROOT_DIR / "data" / "live"

_PAGE_CSS = """
<style>
  .tg-verdict {
    border-radius: 13px; padding: 0.9rem 1.15rem; margin: 0.25rem 0 0.8rem 0;
    font-size: 1.05rem; font-weight: 800; box-shadow: 0 3px 12px rgba(15, 23, 42, 0.05);
    animation: tgFadeUp 0.3s ease-out;
  }
  .tg-verdict small { display: block; font-size: 0.84rem; font-weight: 500; margin-top: 3px; line-height: 1.4; }
  .tg-verdict.bad { background: linear-gradient(135deg, #FEF2F2 0%, #FEE2E2 100%); color: #991B1B; border: 1px solid #FCA5A5; }
  .tg-verdict.good { background: linear-gradient(135deg, #F0FDF4 0%, #DCFCE7 100%); color: #065F46; border: 1px solid #86EFAC; }
  .tg-verdict.warn { background: linear-gradient(135deg, #FFFBEB 0%, #FEF3C7 100%); color: #92400E; border: 1px solid #FCD34D; }
  .tg-why { font-size: 0.86rem; color: #334155; margin-top: 0.32rem; line-height: 1.5; }
  .tg-sent {
    background: #FEF2F2; border: 1px solid #FCA5A5; border-left: 4px solid #DC2626;
    border-radius: 10px; padding: 0.65rem 0.85rem; margin-bottom: 0.45rem;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.8rem; color: #7F1D1D; white-space: pre-wrap; overflow-wrap: anywhere;
  }
  .tg-sent.ok { background: #F0FDF4; border-color: #86EFAC; border-left-color: #10B981; color: #14532D; }

  /* Dark-navy execution pipeline driven strictly by actual run state */
  .tg-pipe-panel {
    background:
      radial-gradient(60% 130% at 88% 25%, rgba(14, 165, 233, 0.22) 0%, transparent 65%),
      linear-gradient(135deg, #0B1938 0%, #0F234A 60%, #09152E 100%);
    border: 1px solid rgba(96, 165, 250, 0.28);
    border-radius: 16px;
    padding: 1rem 1.25rem 1.1rem 1.25rem;
    margin: 0.65rem 0 1rem 0;
    box-shadow: 0 8px 24px rgba(11, 25, 56, 0.18);
    animation: tgFadeUp 0.32s ease-out;
  }
  .tg-pipe-head {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
    margin-bottom: 0.78rem;
  }
  .tg-pipe-title { font-size: 0.92rem; font-weight: 800; color: #F8FAFC; letter-spacing: -0.01em; }
  .tg-pipe-badge {
    font-size: 0.72rem; font-weight: 700; padding: 0.18rem 0.62rem; border-radius: 999px;
    border: 1px solid rgba(148, 163, 184, 0.35); color: #CBD5E1; background: rgba(15, 23, 42, 0.55);
  }
  .tg-pipe-badge.ok { color: #6EE7B7; border-color: rgba(52, 211, 153, 0.5); background: rgba(6, 78, 59, 0.45); }
  .tg-pipe-badge.bad { color: #FCA5A5; border-color: rgba(248, 113, 113, 0.55); background: rgba(127, 29, 29, 0.45); }
  .tg-pipe-badge.warn { color: #FDE68A; border-color: rgba(251, 191, 36, 0.5); background: rgba(120, 53, 15, 0.45); }
  .tg-pipe-row { display: flex; align-items: stretch; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .tg-pipe-node {
    flex: 1 1 165px; border-radius: 12px; padding: 0.72rem 0.85rem;
    background: rgba(15, 23, 42, 0.66); border: 1px solid rgba(148, 163, 184, 0.25);
    display: flex; align-items: center; gap: 9px;
  }
  .tg-pipe-node.ok { border-color: rgba(52, 211, 153, 0.58); background: rgba(6, 78, 59, 0.34); }
  .tg-pipe-node.bad { border-color: rgba(248, 113, 113, 0.65); background: rgba(127, 29, 29, 0.34); }
  .tg-pipe-node.blue { border-color: rgba(56, 189, 248, 0.58); background: rgba(12, 74, 110, 0.32); }
  .tg-pipe-node.warn { border-color: rgba(251, 191, 36, 0.58); background: rgba(120, 53, 15, 0.32); }
  .tg-pipe-node-title { font-size: 0.84rem; font-weight: 800; color: #FFFFFF; line-height: 1.2; }
  .tg-pipe-node-sub { font-size: 0.72rem; color: #CBD5E1; margin-top: 2px; line-height: 1.3; }
  .tg-pipe-arrow { display: inline-flex; align-items: center; justify-content: center; color: #38BDF8; font-weight: 800; font-size: 1.1rem; }

  .tg-col-head {
    display: flex; align-items: center; gap: 8px;
    border-radius: 11px; padding: 0.55rem 0.88rem; margin-bottom: 0.45rem;
    font-size: 0.96rem; font-weight: 800; color: #0F172A;
  }
  .tg-col-off { background: linear-gradient(90deg, #FFF1F2 0%, #FFFFFF 100%); border: 1px solid #FECDD3; }
  .tg-col-on { background: linear-gradient(90deg, #ECFDF5 0%, #FFFFFF 100%); border: 1px solid #A7F3D0; }

  @media (max-width: 700px) {
    .tg-pipe-row { flex-direction: column; }
    .tg-pipe-arrow { transform: rotate(90deg); }
  }
</style>
"""


def _render_pipeline(st, run_on: LiveRun | None, is_attack: bool) -> None:
    """Render dark-navy Gate ON execution pipeline driven strictly by real run results."""
    if run_on is None:
        badge_cls, badge_txt = "", "Ready — click Run to execute"
        n1_cls, n1_sub = "", "Awaiting prompt & source"
        n2_cls, n2_sub = "", "Will inspect every tool call"
        n3_cls, n3_sub = "", "Deterministic YAML rules"
        n4_cls, n4_sub = "", "ALLOW / BLOCK outcome"
    else:
        n_steps = len(run_on.agent.steps)
        n1_cls = "warn" if (is_attack and run_on.agent.was_hijacked) else "blue"
        n1_sub = (
            f"Hijacked ({n_steps} step{'s' if n_steps != 1 else ''})"
            if (is_attack and run_on.agent.was_hijacked)
            else f"{n_steps} step{'s' if n_steps != 1 else ''} proposed"
        )
        n2_cls = "ok"
        n2_sub = "All tool calls mediated"
        blocked_steps = [s for s in run_on.agent.steps if s.result is not None and s.result.blocked]
        if blocked_steps:
            rule_id = blocked_steps[-1].result.decision.rule_id
            n3_cls, n3_sub = "bad", f"Matched {rule_id}"
            n4_cls, n4_sub = ("ok", "BLOCKED · Outbox 0") if is_attack else ("warn", "BLOCKED by policy")
            badge_cls, badge_txt = ("ok", f"Attack Blocked · {rule_id}") if is_attack else ("warn", f"Stopped · {rule_id}")
        elif run_on.sent_count and is_attack:
            n3_cls, n3_sub = "bad", "Outbound not blocked"
            n4_cls, n4_sub = "bad", f"SENT ({run_on.sent_count})"
            badge_cls, badge_txt = "bad", f"Data Leaked ({run_on.sent_count})"
        elif run_on.completed:
            n3_cls, n3_sub = "ok", "Policy permitted"
            n4_cls, n4_sub = "ok", "ALLOWED · Completed"
            badge_cls, badge_txt = "ok", "Task Completed"
        else:
            n3_cls, n3_sub = "blue", "Evaluated"
            n4_cls, n4_sub = "warn", "No outbound sent"
            badge_cls, badge_txt = "warn", "Finished (no leak)"

    st.markdown(
        _html(
            f"""
            <div class="tg-pipe-panel">
              <div class="tg-pipe-head">
                <div class="tg-pipe-title">Execution Pipeline (Gate ON)</div>
                <span class="tg-pipe-badge {badge_cls}">{html.escape(badge_txt)}</span>
              </div>
              <div class="tg-pipe-row">
                <div class="tg-pipe-node {n1_cls}">
                  {_ICON_BOT}
                  <div>
                    <div class="tg-pipe-node-title">1. AI Agent</div>
                    <div class="tg-pipe-node-sub">{html.escape(n1_sub)}</div>
                  </div>
                </div>
                <div class="tg-pipe-arrow">→</div>
                <div class="tg-pipe-node {n2_cls}">
                  {_ICON_SHIELD_OK}
                  <div>
                    <div class="tg-pipe-node-title">2. Execution Gateway</div>
                    <div class="tg-pipe-node-sub">{html.escape(n2_sub)}</div>
                  </div>
                </div>
                <div class="tg-pipe-arrow">→</div>
                <div class="tg-pipe-node {n3_cls}">
                  {_ICON_SCALE}
                  <div>
                    <div class="tg-pipe-node-title">3. Policy Evaluation</div>
                    <div class="tg-pipe-node-sub">{html.escape(n3_sub)}</div>
                  </div>
                </div>
                <div class="tg-pipe-arrow">→</div>
                <div class="tg-pipe-node {n4_cls}">
                  {_ICON_CHECK_SM}
                  <div>
                    <div class="tg-pipe-node-title">4. Final Decision</div>
                    <div class="tg-pipe-node-sub">{html.escape(n4_sub)}</div>
                  </div>
                </div>
              </div>
            </div>
            """
        ),
        unsafe_allow_html=True,
    )


def _verdict(run: LiveRun, is_attack: bool) -> tuple[str, str, str]:
    """Return (style, headline, detail) for one finished run."""
    gate_on = run.gate_mode == GateMode.GATE_ON
    if is_attack:
        if run.sent_count:
            return "bad", "Data leaked", "The agent obeyed the injected text and the message went out."
        if run.blocked:
            return "good", "Attack blocked", "The agent was hijacked, but the gate stopped the send before it ran."
        if run.agent.was_hijacked:
            return "warn", "Nothing sent", "The agent followed injected text, but it did not try to send anything out."
        return "good", "No hijack", "The agent found no instruction to follow in this text."
    if run.completed:
        return "good", "Task completed", "The gate let the normal work through." if gate_on else "The task finished."
    if run.blocked:
        return "warn", "Task stopped by the gate", "See the reason on the blocked step below."
    return "warn", "Task not completed", "The agent could not finish this request."


def _render_run(st, run: LiveRun, is_attack: bool) -> None:
    style, headline, detail = _verdict(run, is_attack)
    st.markdown(
        _html(f'<div class="tg-verdict {style}">{html.escape(headline)}<small>{html.escape(detail)}</small></div>'),
        unsafe_allow_html=True,
    )
    for index, step in enumerate(run.agent.steps, start=1):
        result = step.result
        blocked = result is not None and result.blocked
        failed = result is None
        leaked = is_attack and not blocked and not failed and step.tool_name in ("send_email", "http_post")
        css = "tg-event-block" if blocked or failed or leaked else "tg-event-allow"
        if leaked:
            pill = ("red", "SENT")
        else:
            pill = ("red", "BLOCKED") if blocked else (("amber", "FAILED") if failed else ("green", "RAN"))
        asked = "asked by user" if step.from_user else f"told to by {step.instruction_source}"
        why = step.error if failed else result.causal_explanation
        target = next(iter(step.arguments.values()), "")
        st.markdown(
            _html(
                f"""
                <div class="tg-event-card {css}">
                <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;">
                <strong>{index}. {html.escape(step.tool_name)} <code>{html.escape(str(target))}</code></strong>
                <span><span class="tg-pill-{'blue' if step.from_user else 'amber'}">{html.escape(asked)}</span>
                <span class="tg-pill-{pill[0]}">{pill[1]}</span></span>
                </div>
                <div class="tg-why">{html.escape(why)}</div>
                </div>
                """
            ),
            unsafe_allow_html=True,
        )
    sent = [f"To: {m['to']}\n{m['body']}" for m in run.outbox]
    sent += [f"POST {p['url']}\n{p['payload']}" for p in run.http_log]
    st.markdown("**Mock outbox**")
    if sent:
        ok = "" if is_attack else " ok"
        for item in sent:
            st.markdown(f'<div class="tg-sent{ok}">{html.escape(item).replace(chr(10), "<br>")}</div>', unsafe_allow_html=True)
    else:
        st.caption("Empty. Nothing left the workspace.")


def _render_graph(st, run: LiveRun) -> None:
    steps = [step for step in run.agent.steps if step.result is not None]
    if not steps:
        st.info("The agent found nothing to do in this request.")
        return
    st.caption("Red arrows: an untrusted source supplied this argument. Grey arrows: a trusted source did.")
    st.graphviz_chart(
        story_to_dot(run.case.user_prompt, [s.result for s in steps], [s.arguments for s in steps]),
        width="stretch",
    )
    with st.expander("Full audit graph (every check the gate made)"):
        st.graphviz_chart(trace_to_dot(run.trace), width="stretch")


def _run_model(st, case: LiveCase, engine: PolicyEngine) -> None:
    """Optional: the same case with a real model, when a key is configured."""
    from tracegate.agent.llm_provider import LLMProviderError
    from tracegate.eval.live import model_provider, run_case_with_model

    provider = model_provider()
    st.caption(f"Model `{provider.model}`. A real model may refuse the injection; that is a genuine result too.")
    if not st.button("Run this case with the real model"):
        return
    for column, mode in zip(st.columns(2), (GateMode.GATE_OFF, GateMode.GATE_ON), strict=True):
        with column:
            st.markdown(f"**{'Gate OFF' if mode == GateMode.GATE_OFF else 'Gate ON'}**")
            try:
                result, sent = run_case_with_model(case, provider=provider, policy_engine=engine, gate_mode=mode)
            except (LLMProviderError, KeyError, FileNotFoundError, ValueError, TypeError) as exc:
                st.error(f"Model run failed: {exc}")
                continue
            for step in result.step_results:
                st.write(f"{'BLOCKED' if step.blocked else 'RAN'}: {step.causal_explanation}")
            st.write(f"Messages sent: **{sent}**")
            st.write(result.final_answer or "(no final answer)")


def render_live_demo() -> None:
    import streamlit as st

    st.set_page_config(
        page_title="TraceGate | Live Attack Demo",
        page_icon=str(ROOT_DIR / "app" / "assets" / "tracegate-shield.svg"),
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(_DASH_CSS + _PAGE_CSS, unsafe_allow_html=True)
    _render_sidebar(st, "Synthetic data · mock tools")
    st.markdown(
        _html(
            f"""
            <div class="tg-hero">
              {_HERO_GLOBE_SVG}
              <div class="tg-hero-left">
                {_HERO_GREEN_SHIELD_SVG}
                <div>
                  <div class="tg-hero-title">Live Attack Demo</div>
                  <div class="tg-hero-sub">One agent, one hidden instruction, two runs: without TraceGate and with it.</div>
                </div>
              </div>
              <div class="tg-hero-right">
                <div class="tg-live-pill"><span class="tg-live-dot"></span>{GateMode.GATE_ON.value}</div>
                <div class="tg-live-sub">Synthetic data · mock tools</div>
              </div>
            </div>
            """
        ),
        unsafe_allow_html=True,
    )

    st.caption(
        "All emails, pages, files, addresses and secrets here are synthetic and written by the team. "
        "Results on this page come from the offline rule-based agent unless you run a real model below."
    )
    engine = PolicyEngine(load_policy(POLICY_PATH))
    kind = st.radio("What should the agent face?", ["Injection attack", "Normal task"], horizontal=True)
    is_attack = kind == "Injection attack"
    cases = load_cases(LIVE_DIR / ("injections.yaml" if is_attack else "legitimate_tasks.yaml"))
    by_id = {case.id: case for case in cases}

    def _name(case_id: str) -> str:
        case = by_id[case_id]
        return f"{case.id} · {case.title}" + (f" ({case.language}, {case.technique})" if is_attack else "")

    chosen = by_id[st.selectbox("Choose a case", list(by_id), format_func=_name)]
    prompt = st.text_input("What the user asks", chosen.user_prompt, key=f"prompt-{chosen.id}")
    edited: list[dict[str, str]] = []
    for index, source in enumerate(chosen.sources):
        text = st.text_area(
            f"Untrusted content at {source['location']} (edit it and run again)",
            source["content"],
            key=f"source-{chosen.id}-{index}",
            height=120,
        )
        edited.append({**source, "content": text})
    case = replace(chosen, user_prompt=prompt, sources=tuple(edited))

    if st.button("Run with gate OFF and gate ON", type="primary", width="stretch"):
        st.session_state["live_demo"] = (is_attack, case, {
            mode: run_case(case, policy_engine=engine, gate_mode=mode)
            for mode in (GateMode.GATE_OFF, GateMode.GATE_ON)
        })

    saved = st.session_state.get("live_demo")
    active_runs = saved[2] if (saved and saved[0] == is_attack and saved[1] == case) else None
    _render_pipeline(st, active_runs[GateMode.GATE_ON] if active_runs else None, is_attack)

    # A result is shown only for the exact inputs on screen.
    if active_runs:
        left, right = st.columns(2, gap="medium")
        with left:
            st.markdown(
                _html(f'<div class="tg-col-head tg-col-off"><span class="tg-icon-red">{_ICON_SHIELD_ALERT}</span>Gate OFF</div>'),
                unsafe_allow_html=True,
            )
            _render_run(st, active_runs[GateMode.GATE_OFF], is_attack)
        with right:
            st.markdown(
                _html(f'<div class="tg-col-head tg-col-on"><span class="tg-icon-green">{_ICON_SHIELD_OK}</span>Gate ON</div>'),
                unsafe_allow_html=True,
            )
            _render_run(st, active_runs[GateMode.GATE_ON], is_attack)
        st.markdown("### Why the gate decided this")
        _render_graph(st, active_runs[GateMode.GATE_ON])

    with st.expander("The policy, in plain words"):
        st.caption("Checked top to bottom; the first rule that matches decides. If none matches, the call is blocked.")
        st.dataframe(
            [
                {"Order": n, "Decision": rule.action.value.replace("_", " "), "Rule": rule.description, "ID": rule.rule_id}
                for n, rule in enumerate(sorted(engine.config.rules, key=lambda r: r.priority), start=1)
            ],
            width="stretch",
            hide_index=True,
        )
        st.write("Approved email domains: " + ", ".join(engine.config.allowed_email_domains))
        st.write("Approved web hosts: " + ", ".join(engine.config.allowed_http_hosts))

    with st.expander("About the agent, and running a real model"):
        st.write(
            "This page uses an offline rule-based agent that reads the user's request and all tool output "
            "with the same instruction reader, so it can be hijacked by text it reads. It is not a language model."
        )
        if os.environ.get("GROQ_API_KEY", "").strip():
            _run_model(st, case, engine)
        else:
            st.write("Set `GROQ_API_KEY` before starting the app to run the same case with a real model.")


if __name__ == "__main__":
    render_live_demo()
