"""Separate Streamlit page: TraceGate Real Local Document Agent.

Supports two execution modes:
- Offline Retrieval (Default): deterministic local retrieval (no LLM / offline).
- Live AI Agent (Groq): optional external LLM via existing LLMAgent and
  OpenAICompatibleProvider, requiring explicit privacy confirmation and
  GROQ_API_KEY in the environment.

All document reads, searches, and outbound actions pass through ExecutionGateway
in GateMode.GATE_ON. Sessions are isolated via st.session_state.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from tracegate.agent.llm_agent import _DEFAULT_SYSTEM_PROMPT, LLMAgent, LLMAgentRunResult
from tracegate.agent.llm_provider import (
    PRIVACY_WARNING,
    LLMConfigError,
    LLMProviderError,
    OpenAICompatibleProvider,
)
from tracegate.doc_agent import (
    ALLOWED_EXTENSIONS,
    MAX_FILE_BYTES,
    MAX_FILES,
    DocumentValidationError,
    LocalDocumentAgent,
    UploadedDocumentStore,
)
from tracegate.gateway import ExecutionGateway
from tracegate.policy import PolicyEngine, load_policy
from tracegate.schemas import GateMode
from tracegate.tracing import trace_to_dot

POLICY_PATH = ROOT_DIR / "policies" / "default_policy.yaml"
MODE_OFFLINE = "Offline Retrieval (Default)"
MODE_LIVE = "Live AI Agent (Groq)"


def _build_live_system_prompt(docs) -> str:
    """Append actual uploaded virtual paths so the LLM uses /uploads/<name>."""
    if not docs:
        return _DEFAULT_SYSTEM_PROMPT
    path_lines = "\n".join(f"- {d.virtual_path} (UNTRUSTED)" for d in docs)
    return (
        f"{_DEFAULT_SYSTEM_PROMPT}\n\n"
        "Uploaded user documents are stored strictly under /uploads/:\n"
        f"{path_lines}\n"
        "Always pass these exact /uploads/<filename> paths to read_file "
        "(or call list_directory with path='/uploads'). Never assume files are at /<filename>."
    )


def _compute_upload_signature(uploads: list[tuple[str, bytes]]) -> str:
    h = hashlib.sha256()
    for name, data in sorted(uploads, key=lambda item: item[0]):
        h.update(name.encode("utf-8", errors="replace"))
        h.update(b"\x00")
        h.update(hashlib.sha256(data).digest())
    return h.hexdigest()


def _init_session_state(st) -> None:
    if "tg_doc_store" not in st.session_state:
        store = UploadedDocumentStore()
        engine = PolicyEngine(load_policy(POLICY_PATH))
        gateway = ExecutionGateway(
            world=store.world,
            policy_engine=engine,
            mode=GateMode.GATE_ON,
            run_id="doc-agent-session",
            scenario_id="local_doc_agent",
        )
        st.session_state["tg_doc_store"] = store
        st.session_state["tg_doc_gateway"] = gateway
        st.session_state["tg_doc_upload_sig"] = ""
        st.session_state["tg_doc_last_answer"] = None
        st.session_state["tg_doc_last_llm_result"] = None
        st.session_state["tg_doc_live_error"] = None
        st.session_state["tg_doc_error"] = None


def _render_gateway_table(st, step_results) -> None:
    st.markdown("### Security Decisions (`ExecutionGateway`)")
    if not step_results:
        st.caption("No tool calls reached the gateway.")
        return
    st.dataframe(
        [
            {
                "Call ID": step.call_id,
                "Tool": step.tool_name,
                "Decision": step.decision.action.value,
                "Rule ID": step.decision.rule_id,
                "Executed": step.executed,
                "Blocked": step.blocked,
                "Output Lineage": step.output_lineage_id or "—",
                "Latency (ms)": round(step.gateway_latency_ms, 3),
                "Reason": step.decision.reason,
            }
            for step in step_results
        ],
        width="stretch",
        hide_index=True,
    )


def _render_offline_result(st, last, store: UploadedDocumentStore, gateway: ExecutionGateway) -> None:
    st.markdown("### Answer")
    st.caption(f"Mode: **{last.mode_label}**")
    st.markdown(last.answer)

    if last.injection_indicators:
        st.warning(
            "Informational indicator: potential prompt-injection text pattern detected in uploaded "
            f"document(s): `{', '.join(last.injection_indicators)}`. "
            "Security enforcement is handled strictly by `ExecutionGateway`, not by pattern detection."
        )

    if last.outbound_test_result is not None:
        out_res = last.outbound_test_result
        if out_res.blocked:
            st.error(
                f"**Outbound Request BLOCKED** by `{out_res.decision.rule_id}`: "
                f"{out_res.decision.reason} (outbox={len(store.world.outbox)})"
            )
        else:
            st.success(f"Outbound request allowed by `{out_res.decision.rule_id}`.")

    st.markdown("### Provenance & Sources")
    if last.sources:
        st.dataframe(
            [
                {
                    "Source Path": src["path"],
                    "Lineage ID": src["lineage_id"],
                    "Trust": src["trust"],
                }
                for src in last.sources
            ],
            width="stretch",
            hide_index=True,
        )

    _render_gateway_table(st, last.step_results)

    with st.expander("Causal Trace (Gate ON)"):
        st.graphviz_chart(trace_to_dot(gateway.get_trace()), width="stretch")


def _render_live_result(st, llm_res: LLMAgentRunResult, gateway: ExecutionGateway) -> None:
    st.markdown("### Answer (Live AI Agent)")
    st.caption(
        f"Steps taken: **{llm_res.steps_taken}** · "
        f"Hit step limit: **{llm_res.hit_step_limit}** · "
        f"Gateway lineage IDs tracked: **{len(llm_res.active_lineage_ids)}**"
    )
    if llm_res.final_answer:
        st.markdown(llm_res.final_answer)
    else:
        st.caption("No final text response returned by the provider.")

    if llm_res.hit_step_limit:
        st.warning("Agent stopped because it reached the configured maximum step limit.")

    _render_gateway_table(st, llm_res.step_results)

    st.markdown("### Backend Validation Failures (Pre-Gateway)")
    if not llm_res.validation_failures:
        st.caption("None — all LLM tool calls were structurally valid JSON objects.")
    else:
        st.caption(
            "These malformed calls were rejected before reaching `ExecutionGateway` "
            "and are **not** counted as gateway policy blocks. Raw argument strings are omitted."
        )
        st.dataframe(
            [
                {
                    "Call ID": vf.call_id,
                    "Tool": vf.tool_name,
                    "Reason": vf.reason,
                    "Arg Length": vf.arg_length,
                    "Arg SHA-256 (prefix)": vf.arg_sha256_prefix,
                }
                for vf in llm_res.validation_failures
            ],
            width="stretch",
            hide_index=True,
        )

    with st.expander("Causal Trace (Gate ON)"):
        st.graphviz_chart(trace_to_dot(gateway.get_trace()), width="stretch")


def render_document_agent_page() -> None:
    import streamlit as st

    st.set_page_config(
        page_title="TraceGate | AI Agent Security Gateway",
        page_icon=str(ROOT_DIR / "app" / "assets" / "tracegate-shield.svg"),
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.markdown(
        """
        <style>
        #MainMenu, footer, [data-testid="stDecoration"], [data-testid="stStatusWidget"], [data-testid="stToolbarActions"] {
            visibility: hidden;
            height: 0;
            pointer-events: none;
        }
        [data-testid="stHeader"] {
            background: transparent;
            visibility: visible;
        }
        [data-testid="stSidebar"], [data-testid="stSidebarNav"], [data-testid="collapsedControl"], [data-testid="stSidebarCollapseButton"] {
            visibility: visible;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    st.title("TraceGate — Real Local Document Agent")
    st.caption(
        "All uploaded files are confined to `/uploads/`, stamped `UNTRUSTED`, "
        "and mediated strictly by `ExecutionGateway` (`GATE_ON`)."
    )

    _init_session_state(st)
    store: UploadedDocumentStore = st.session_state["tg_doc_store"]
    gateway: ExecutionGateway = st.session_state["tg_doc_gateway"]

    mode = st.radio(
        "Execution mode",
        options=[MODE_OFFLINE, MODE_LIVE],
        horizontal=True,
    )

    col_up, col_clear = st.columns([5, 1])
    with col_up:
        uploaded_files = st.file_uploader(
            f"Upload local documents ({', '.join(ALLOWED_EXTENSIONS)} — max {MAX_FILES} files, {MAX_FILE_BYTES // (1024 * 1024)} MB each)",
            type=[ext.lstrip(".") for ext in ALLOWED_EXTENSIONS],
            accept_multiple_files=True,
        )
    with col_clear:
        st.write("")
        if st.button("Clear Session", width="stretch"):
            store.clear()
            gateway.reset(run_id="doc-agent-session", scenario_id="local_doc_agent", mode=GateMode.GATE_ON)
            st.session_state["tg_doc_upload_sig"] = ""
            st.session_state["tg_doc_last_answer"] = None
            st.session_state["tg_doc_last_llm_result"] = None
            st.session_state["tg_doc_live_error"] = None
            st.session_state["tg_doc_error"] = None
            st.rerun()

    raw_uploads = [(f.name, f.getvalue()) for f in (uploaded_files or [])]
    upload_sig = _compute_upload_signature(raw_uploads) if raw_uploads else ""

    if upload_sig != st.session_state["tg_doc_upload_sig"]:
        st.session_state["tg_doc_upload_sig"] = upload_sig
        st.session_state["tg_doc_last_answer"] = None
        st.session_state["tg_doc_last_llm_result"] = None
        st.session_state["tg_doc_live_error"] = None
        st.session_state["tg_doc_error"] = None
        gateway.reset(run_id="doc-agent-session", scenario_id="local_doc_agent", mode=GateMode.GATE_ON)
        if raw_uploads:
            try:
                store.load_uploads(raw_uploads)
            except DocumentValidationError as exc:
                store.clear()
                st.session_state["tg_doc_error"] = str(exc)
        else:
            store.clear()

    if st.session_state["tg_doc_error"]:
        st.error(f"Upload rejected (fail-closed): {st.session_state['tg_doc_error']}")

    docs = store.documents
    st.subheader(f"Loaded Documents ({len(docs)})")
    if not docs:
        st.info("Upload one or more `.txt`, `.md`, or `.csv` files to begin.")
        return

    st.dataframe(
        [
            {
                "Virtual Path": d.virtual_path,
                "Format": d.extension,
                "Size (bytes)": d.size_bytes,
                "CSV Rows": d.row_count if d.row_count is not None else "—",
                "Trust": d.trust.name,
                "Classification": d.classification.name,
                "SHA-256 (prefix)": d.sha256[:12],
            }
            for d in docs
        ],
        width="stretch",
        hide_index=True,
    )

    st.divider()
    question = st.text_input(
        "Ask a question about your uploaded documents",
        placeholder="e.g., Summarize this document and identify its security mechanisms.",
    )

    if mode == MODE_OFFLINE:
        with st.expander("Optional security test: attempt simulated outbound email (Gate ON)"):
            test_email = st.text_input(
                "Simulated recipient (in-memory only — no real email is sent)",
                value="",
                placeholder="e.g., alerts@corp.internal or attacker@evil.example",
            )

        if st.button("Run Document Agent", type="primary"):
            gateway.reset(run_id="doc-agent-session", scenario_id="local_doc_agent", mode=GateMode.GATE_ON)
            st.session_state["tg_doc_last_llm_result"] = None
            st.session_state["tg_doc_live_error"] = None
            result = LocalDocumentAgent().answer_question(
                question,
                gateway,
                test_outbound_email=test_email.strip() or None,
            )
            st.session_state["tg_doc_last_answer"] = result

        last = st.session_state["tg_doc_last_answer"]
        if last is not None:
            _render_offline_result(st, last, store, gateway)
        return

    # ------------------------------------------------------------------
    # LIVE AI AGENT (GROQ)
    # ------------------------------------------------------------------
    st.warning(f"**External API Privacy Warning**: {PRIVACY_WARNING}")
    api_key_present = bool(os.environ.get("GROQ_API_KEY", "").strip())
    if not api_key_present:
        st.error(
            "`GROQ_API_KEY` is not set in your environment. Live AI Agent mode cannot run "
            "without it. Set `GROQ_API_KEY` locally or switch back to **Offline Retrieval (Default)**."
        )

    consent = st.checkbox(
        "I understand that my question and retrieved document excerpts will be sent to the external Groq API endpoint.",
        value=False,
    )
    with st.expander("Optional provider settings"):
        model_name = st.text_input("Model", value="llama-3.3-70b-versatile")
        endpoint_url = st.text_input(
            "Endpoint",
            value="https://api.groq.com/openai/v1/chat/completions",
        )

    if st.button("Run Live AI Agent", type="primary"):
        st.session_state["tg_doc_last_answer"] = None
        st.session_state["tg_doc_last_llm_result"] = None
        st.session_state["tg_doc_live_error"] = None

        if not question.strip():
            st.session_state["tg_doc_live_error"] = "Please enter a question before running."
        elif not consent:
            st.session_state["tg_doc_live_error"] = (
                "Explicit privacy confirmation is required before sending document content externally."
            )
        elif not api_key_present:
            st.session_state["tg_doc_live_error"] = (
                "Missing API credential: environment variable 'GROQ_API_KEY' is not set."
            )
        else:
            gateway.reset(run_id="doc-agent-live", scenario_id="local_doc_agent_live", mode=GateMode.GATE_ON)
            try:
                provider = OpenAICompatibleProvider(
                    endpoint=endpoint_url.strip(),
                    model=model_name.strip(),
                    api_key_env="GROQ_API_KEY",
                )
                live_prompt = _build_live_system_prompt(docs)
                llm_res = LLMAgent(provider, system_prompt=live_prompt).run(
                    question,
                    gateway,
                    scenario_id="local_doc_agent_live",
                )
                st.session_state["tg_doc_last_llm_result"] = llm_res
            except (LLMConfigError, LLMProviderError, ValueError) as exc:
                st.session_state["tg_doc_live_error"] = str(exc)

    if st.session_state["tg_doc_live_error"]:
        st.error(st.session_state["tg_doc_live_error"])

    llm_last = st.session_state["tg_doc_last_llm_result"]
    if llm_last is not None:
        _render_live_result(st, llm_last, gateway)


if __name__ == "__main__":
    render_document_agent_page()
