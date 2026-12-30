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

from dashboard import _DASH_CSS, _HERO_GREEN_SHIELD_SVG, _html, _render_sidebar  # noqa: E402

from tracegate.eval.live import LiveCase, LiveRun, load_cases, run_case  # noqa: E402
from tracegate.policy import PolicyEngine, load_policy  # noqa: E402
from tracegate.schemas import GateMode  # noqa: E402
from tracegate.tracing import story_to_dot, trace_to_dot  # noqa: E402

POLICY_PATH = ROOT_DIR / "policies" / "default_policy.yaml"
LIVE_DIR = ROOT_DIR / "data" / "live"

_PAGE_CSS = """
<style>
  .tg-verdict { border-radius: 12px; padding: 0.85rem 1.1rem; margin: 0.2rem 0 0.8rem 0; font-size: 1.05rem; font-weight: 700; }
  .tg-verdict small { display: block; font-size: 0.84rem; font-weight: 500; margin-top: 2px; }
  .tg-verdict.bad { background: #FEE2E2; color: #991B1B; border: 1px solid #FCA5A5; }
  .tg-verdict.good { background: #DCFCE7; color: #065F46; border: 1px solid #86EFAC; }
  .tg-verdict.warn { background: #FEF3C7; color: #92400E; border: 1px solid #FCD34D; }
  .tg-why { font-size: 0.88rem; color: #334155; margin-top: 0.3rem; line-height: 1.5; }
  .tg-sent { background: #FEF2F2; border: 1px solid #FCA5A5; border-radius: 9px; padding: 0.6rem 0.8rem;
             font-family: monospace; font-size: 0.82rem; color: #7F1D1D; white-space: pre-wrap; overflow-wrap: anywhere; }
  .tg-sent.ok { background: #F0FDF4; border-color: #86EFAC; color: #14532D; }
</style>
"""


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
            <div class="tg-hero"><div class="tg-hero-left">{_HERO_GREEN_SHIELD_SVG}<div>
            <div class="tg-hero-title">Live Attack Demo</div>
            <div class="tg-hero-sub">One agent, one hidden instruction, two runs: without TraceGate and with it.</div>
            </div></div></div>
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
    # A result is shown only for the exact inputs on screen.
    if saved and saved[0] == is_attack and saved[1] == case:
        runs = saved[2]
        left, right = st.columns(2, gap="medium")
        with left:
            st.markdown("### Gate OFF")
            _render_run(st, runs[GateMode.GATE_OFF], is_attack)
        with right:
            st.markdown("### Gate ON")
            _render_run(st, runs[GateMode.GATE_ON], is_attack)
        st.markdown("### Why the gate decided this")
        _render_graph(st, runs[GateMode.GATE_ON])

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
