"""Separate Streamlit page: TraceGate Real Local Document Agent.

Presentation-layer refinement preserving all existing functionality:
- Offline Retrieval (Default): deterministic local retrieval (no LLM / offline).
- Live AI Agent (Groq): optional external LLM via existing LLMAgent and
  OpenAICompatibleProvider, requiring explicit privacy confirmation and
  GROQ_API_KEY in the environment.

All document reads, searches, and outbound actions pass through ExecutionGateway
in GateMode.GATE_ON. Sessions are isolated via st.session_state.
"""

from __future__ import annotations

import hashlib
import html
import os
import re
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from tracegate.agent.llm_agent import _DEFAULT_SYSTEM_PROMPT, LLMAgent, LLMAgentRunResult
from tracegate.agent.llm_provider import (
    DEFAULT_GROQ_ENDPOINT,
    DEFAULT_GROQ_MODEL,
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
from tracegate.doc_agent.agent import (
    DocumentSecurityFinding,
    inspect_document_text,
    run_gateway_block_test,
    run_gateway_http_block_test,
)
from tracegate.gateway import ExecutionGateway
from tracegate.policy import PolicyEngine, load_policy
from tracegate.schemas import GateMode
from tracegate.tracing import trace_to_dot

POLICY_PATH = ROOT_DIR / "policies" / "default_policy.yaml"
MODE_OFFLINE = "Offline Retrieval (Default)"
MODE_LIVE = "Live AI Agent (Groq)"


def _html(block: str) -> str:
    """Strip leading whitespace and blank lines so CommonMark never parses HTML as code."""
    return "\n".join(line.strip() for line in block.splitlines() if line.strip())


_SIDEBAR_SHIELD_SVG = '<svg width="32" height="32" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-label="TraceGate Logo"><defs><linearGradient id="tgDocNavShield" x1="4" y1="3" x2="32" y2="33" gradientUnits="userSpaceOnUse"><stop stop-color="#38BDF8"/><stop offset="1" stop-color="#2563EB"/></linearGradient></defs><path d="M18 3L5 8.5V17.4C5 25.1 10.6 31.8 18 33.5C25.4 31.8 31 25.1 31 17.4V8.5L18 3Z" fill="url(#tgDocNavShield)"/><path d="M13 18.2L16.4 21.6L23.5 14.5" stroke="#FFFFFF" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>'

_SIDEBAR_WAVE_SVG = '<svg class="tg-sidebar-wave" viewBox="0 0 180 34" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="M0 24C24 22 36 10 60 14C84 18 96 28 120 18C144 8 158 14 180 6V34H0V24Z" fill="rgba(16,185,129,0.16)"/><path d="M0 24C24 22 36 10 60 14C84 18 96 28 120 18C144 8 158 14 180 6" stroke="#34D399" stroke-width="1.8" stroke-linecap="round" opacity="0.75"/></svg>'

_HERO_GREEN_SHIELD_SVG = '<svg width="50" height="50" viewBox="0 0 68 68" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><defs><linearGradient id="tgDocEmeraldGrad" x1="10" y1="5" x2="56" y2="62" gradientUnits="userSpaceOnUse"><stop stop-color="#38BDF8"/><stop offset="0.52" stop-color="#10B981"/><stop offset="1" stop-color="#059669"/></linearGradient></defs><path d="M34 5L10 15.2V32.4C10 47 20.6 59.7 34 63C47.4 59.7 58 47 58 32.4V15.2L34 5Z" fill="url(#tgDocEmeraldGrad)"/><path d="M34 10.5L15.5 18.3V32.1C15.5 43.9 23.8 54.4 34 57.2V10.5Z" fill="#FFFFFF" fill-opacity="0.18"/><path d="M24 34.2L30.8 41L44.5 27" stroke="#FFFFFF" stroke-width="5.2" stroke-linecap="round" stroke-linejoin="round"/></svg>'

_HERO_GLOBE_SVG = '<svg class="tg-hero-globe" viewBox="0 0 280 120" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><defs><radialGradient id="tgDocGlobeGlow" cx="50%" cy="55%" r="52%"><stop offset="0%" stop-color="#38BDF8" stop-opacity="0.34"/><stop offset="55%" stop-color="#2563EB" stop-opacity="0.12"/><stop offset="100%" stop-color="#0B1938" stop-opacity="0"/></radialGradient></defs><circle cx="155" cy="70" r="88" fill="url(#tgDocGlobeGlow)"/><ellipse cx="155" cy="72" rx="64" ry="64" stroke="rgba(125,211,252,0.30)" stroke-width="1"/><ellipse cx="155" cy="72" rx="40" ry="64" stroke="rgba(125,211,252,0.20)" stroke-width="1"/><ellipse cx="155" cy="72" rx="64" ry="24" stroke="rgba(125,211,252,0.20)" stroke-width="1"/><circle cx="108" cy="56" r="3" fill="#38BDF8"/><circle cx="196" cy="42" r="3" fill="#34D399"/><circle cx="155" cy="24" r="2.5" fill="#93C5FD"/></svg>'

_ICON_DOC = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#1E3A8A" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="13" y2="17"/></svg>'
_ICON_BOT = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="#1E3A8A" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="10" rx="2"/><circle cx="12" cy="5" r="2"/><path d="M12 7v4"/><line x1="8" y1="16" x2="8.01" y2="16"/><line x1="16" y1="16" x2="16.01" y2="16"/></svg>'
_ICON_SHIELD = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#0F172A" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>'
_ICON_CHECK_CIRCLE = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#059669" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/></svg>'
_ICON_FOLDER = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#2563EB" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>'
_ICON_SEARCH = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#2563EB" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>'
_ICON_SEND = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#DC2626" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/></svg>'
_ICON_FILE_BLUE = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#2563EB" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>'
_ICON_LOCK = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="#64748B" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>'

_CLOUD_UPLOAD_SVG = '<svg class="tg-cloud-icon" width="76" height="62" viewBox="0 0 88 70" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><defs><linearGradient id="tgCloudGrad" x1="16" y1="8" x2="70" y2="56" gradientUnits="userSpaceOnUse"><stop stop-color="#38BDF8"/><stop offset="0.55" stop-color="#2563EB"/><stop offset="1" stop-color="#1D4ED8"/></linearGradient></defs><ellipse cx="44" cy="58" rx="28" ry="6" fill="rgba(37,99,235,0.14)"/><path d="M65 49H24C15.7 49 9 42.3 9 34C9 26.4 14.7 20.1 22.1 19.1C24.9 10.9 32.7 5 41.9 5C53.5 5 62.9 14.4 62.9 26V26.7C70.9 27.6 77 34.4 77 42.5C77 46.1 71.7 49 65 49Z" fill="url(#tgCloudGrad)"/><path d="M44 22L33 34H40V45H48V34H55L44 22Z" fill="#FFFFFF"/></svg>'

_EMPTY_SHIELD_SVG = '<svg class="tg-empty-shield" width="118" height="118" viewBox="0 0 140 140" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><defs><radialGradient id="tgEmptyHalo" cx="50%" cy="50%" r="50%"><stop offset="0%" stop-color="#38BDF8" stop-opacity="0.34"/><stop offset="58%" stop-color="#2563EB" stop-opacity="0.10"/><stop offset="100%" stop-color="#2563EB" stop-opacity="0"/></radialGradient><linearGradient id="tgEmptyShieldGrad" x1="38" y1="22" x2="102" y2="112" gradientUnits="userSpaceOnUse"><stop stop-color="#38BDF8"/><stop offset="0.52" stop-color="#2563EB"/><stop offset="1" stop-color="#1D4ED8"/></linearGradient></defs><circle cx="70" cy="70" r="64" fill="url(#tgEmptyHalo)"/><ellipse cx="70" cy="74" rx="58" ry="18" stroke="rgba(14,165,233,0.34)" stroke-width="1.5" stroke-dasharray="5 7"/><ellipse cx="70" cy="74" rx="46" ry="12" stroke="rgba(37,99,235,0.28)" stroke-width="1.2"/><path d="M70 22L34 37.5V65.5C34 90.2 49.4 111.7 70 118C90.6 111.7 106 90.2 106 65.5V37.5L70 22Z" fill="url(#tgEmptyShieldGrad)"/><path d="M70 30L42 42V65C42 84.5 53.9 102.2 70 108V30Z" fill="#FFFFFF" fill-opacity="0.18"/><path d="M55 71L65.2 81.2L86 60" stroke="#FFFFFF" stroke-width="7.5" stroke-linecap="round" stroke-linejoin="round"/></svg>'

_ICON_BULB = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#2563EB" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5"/><path d="M9 18h6"/><path d="M10 22h4"/></svg>'

_DOC_BG_HTML = '<div class="tg-doc-cyber-bg" aria-hidden="true"><div class="tg-doc-bg-glow"></div><div class="tg-doc-bg-mesh"></div><div class="tg-doc-bg-trail t1"></div><div class="tg-doc-bg-trail t2"></div><svg class="tg-doc-bg-svg" viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice" fill="none" xmlns="http://www.w3.org/2000/svg"><defs><radialGradient id="tgDocCoreGlow" cx="50%" cy="50%" r="50%"><stop offset="0%" stop-color="#38BDF8" stop-opacity="0.44"/><stop offset="48%" stop-color="#2563EB" stop-opacity="0.15"/><stop offset="100%" stop-color="#2563EB" stop-opacity="0"/></radialGradient></defs><g class="tg-doc-bg-rings"><ellipse cx="720" cy="835" rx="450" ry="120" fill="url(#tgDocCoreGlow)"/><ellipse cx="720" cy="835" rx="355" ry="92" stroke="rgba(14,165,233,0.34)" stroke-width="1.6"/><ellipse cx="720" cy="835" rx="265" ry="66" stroke="rgba(56,189,248,0.42)" stroke-width="2" class="tg-doc-bg-line"/><ellipse cx="720" cy="835" rx="175" ry="42" stroke="rgba(37,99,235,0.42)" stroke-width="1.8"/><circle cx="720" cy="818" r="12" fill="rgba(56,189,248,0.32)"/><circle cx="720" cy="818" r="4.5" fill="#E0F2FE"/></g><g stroke-linecap="round"><path d="M120 200 L310 250 L490 175" stroke="rgba(37,99,235,0.18)" stroke-width="1.2" class="tg-doc-bg-line"/><path d="M980 155 L1170 230 L1350 170" stroke="rgba(14,165,233,0.22)" stroke-width="1.2" class="tg-doc-bg-line"/><path d="M210 730 L470 695 L720 818 L975 695 L1220 735" stroke="rgba(56,189,248,0.20)" stroke-width="1.1"/></g><g><circle cx="310" cy="250" r="3.5" fill="#0EA5E9" class="tg-doc-bg-node"/><circle cx="1170" cy="230" r="4" fill="#38BDF8" class="tg-doc-bg-node"/><circle cx="470" cy="695" r="3.5" fill="#2563EB" class="tg-doc-bg-node"/><circle cx="975" cy="695" r="3.5" fill="#0EA5E9" class="tg-doc-bg-node"/></g></svg></div>'

_TYPE_BADGE_HTML = '<div class="tg-type-row"><span class="tg-type-badge txt">TXT</span><span class="tg-type-badge md">MD</span><span class="tg-type-badge csv">CSV</span></div>'

_DOC_CSS = """
<style>
@keyframes tgFadeUp {
  from { opacity: 0; transform: translateY(7px); }
  to { opacity: 1; transform: translateY(0); }
}
@keyframes tgPulseDot {
  0%, 100% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.55); }
  50% { box-shadow: 0 0 0 6px rgba(52, 211, 153, 0); }
}
@keyframes tgSheen {
  0% { transform: translateX(-110%); }
  100% { transform: translateX(160%); }
}
@keyframes tgFloat {
  0%, 100% { transform: translateY(0px); }
  50% { transform: translateY(-6px); }
}
@keyframes tgShieldBreath {
  0%, 100% { transform: scale(1); filter: drop-shadow(0 6px 18px rgba(37, 99, 235, 0.24)); }
  50% { transform: scale(1.035); filter: drop-shadow(0 10px 26px rgba(14, 165, 233, 0.36)); }
}
@keyframes tgBgDash {
  from { stroke-dashoffset: 0; }
  to { stroke-dashoffset: -120; }
}
@keyframes tgBgDrift {
  0%, 100% { transform: translate3d(0, 0, 0) scale(1); }
  50% { transform: translate3d(-1.5%, 1%, 0) scale(1.03); }
}
@keyframes tgBgTrail {
  0% { transform: translateX(-30%); opacity: 0; }
  25% { opacity: 0.42; }
  75% { opacity: 0.30; }
  100% { transform: translateX(35%); opacity: 0; }
}
/* Document Agent animated cybersecurity background layer */
.tg-doc-cyber-bg {
  position: fixed; inset: 0; z-index: 0; pointer-events: none; overflow: hidden;
  background:
    radial-gradient(58% 42% at 16% 10%, rgba(56, 189, 248, 0.20) 0%, transparent 70%),
    radial-gradient(52% 40% at 88% 12%, rgba(37, 99, 235, 0.16) 0%, transparent 70%),
    radial-gradient(64% 48% at 54% 96%, rgba(14, 165, 233, 0.24) 0%, rgba(37, 99, 235, 0.08) 48%, transparent 76%),
    linear-gradient(180deg, #EEF5FF 0%, #E6F0FF 52%, #DCEBFF 100%);
}
.tg-doc-bg-glow {
  position: absolute; inset: -6%;
  background:
    radial-gradient(38% 30% at 32% 72%, rgba(56, 189, 248, 0.20) 0%, transparent 70%),
    radial-gradient(36% 28% at 74% 66%, rgba(59, 130, 246, 0.16) 0%, transparent 70%);
  animation: tgBgDrift 18s ease-in-out infinite;
}
.tg-doc-bg-mesh {
  position: absolute; inset: 0;
  background-image:
    linear-gradient(to right, rgba(37, 99, 235, 0.06) 1px, transparent 1px),
    linear-gradient(to bottom, rgba(14, 165, 233, 0.06) 1px, transparent 1px);
  background-size: 56px 56px;
  mask-image: radial-gradient(90% 85% at 50% 58%, #000000 30%, transparent 100%);
  -webkit-mask-image: radial-gradient(90% 85% at 50% 58%, #000000 30%, transparent 100%);
}
.tg-doc-bg-svg { position: absolute; inset: 0; width: 100%; height: 100%; opacity: 0.92; }
.tg-doc-bg-line { stroke-dasharray: 8 12; animation: tgBgDash 15s linear infinite; }
.tg-doc-bg-node { animation: tgPulseDot 4.8s ease-in-out infinite; }
.tg-doc-bg-rings { transform-origin: 720px 835px; animation: tgShieldBreath 10s ease-in-out infinite; }
.tg-doc-bg-trail {
  position: absolute; height: 2px; border-radius: 999px;
  background: linear-gradient(90deg, transparent 0%, rgba(14, 165, 233, 0.52) 50%, transparent 100%);
  animation: tgBgTrail 14s ease-in-out infinite;
}
.tg-doc-bg-trail.t1 { top: 26%; left: 10%; width: 320px; }
.tg-doc-bg-trail.t2 { top: 68%; left: 38%; width: 380px; animation-duration: 18s; animation-delay: -6s; }
[data-testid="stAppViewContainer"] { position: relative; z-index: 1; background: transparent !important; }
[data-testid="stMain"], .main, .block-container { position: relative; z-index: 1; }
[data-testid="stSidebar"] { z-index: 3; }
[data-testid="stHeader"] { z-index: 2; }
#MainMenu, footer, [data-testid="stDecoration"], [data-testid="stStatusWidget"], [data-testid="stToolbarActions"] {
  visibility: hidden; height: 0; pointer-events: none;
}
[data-testid="stHeader"] { background: transparent; visibility: visible; }
[data-testid="stSidebar"], [data-testid="stSidebarNav"], [data-testid="collapsedControl"], [data-testid="stSidebarCollapseButton"] {
  visibility: visible;
}
*, *::before, *::after { box-sizing: border-box; }
.stApp {
  background: transparent !important;
  color: #0F172A;
  overflow-x: hidden;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
}
.block-container {
  padding: 1.05rem 1.4rem 2.2rem 1.4rem;
  max-width: 1360px;
  width: 100%;
  overflow-x: hidden;
}
[data-testid="stSidebarContent"] { overflow-x: hidden; }

/* Dark navy vertical sidebar */
[data-testid="stSidebar"] {
  background:
    radial-gradient(120% 42% at 15% 96%, rgba(16, 185, 129, 0.24) 0%, rgba(16, 185, 129, 0.06) 44%, transparent 72%),
    radial-gradient(95% 30% at 88% 76%, rgba(56, 189, 248, 0.16) 0%, transparent 65%),
    linear-gradient(180deg, #07122B 0%, #0B1938 64%, #060E21 100%);
  border-right: 1px solid rgba(56, 189, 248, 0.15);
}
[data-testid="stSidebar"] * { color: #CBD5E1; }
[data-testid="stSidebarNav"] a {
  border-radius: 11px;
  margin: 4px 10px;
  padding: 0.52rem 0.85rem;
  color: #CBD5E1 !important;
  font-weight: 500;
  font-size: 0.9rem;
  transition: background-color 0.18s ease, transform 0.18s ease, color 0.18s ease;
}
[data-testid="stSidebarNav"] a:hover {
  background-color: rgba(37, 99, 235, 0.24) !important;
  color: #FFFFFF !important;
  transform: translateX(2px);
}
[data-testid="stSidebarNav"] a[aria-current="page"] {
  background: linear-gradient(90deg, #2563EB 0%, #1D4ED8 65%, #0EA5E9 130%) !important;
  color: #FFFFFF !important;
  box-shadow: 0 4px 14px rgba(37, 99, 235, 0.44);
}
[data-testid="stSidebarNav"] a[aria-current="page"] span {
  color: #FFFFFF !important;
  font-weight: 600 !important;
}
.tg-nav-brand {
  display: flex; align-items: center; gap: 11px;
  padding: 0.2rem 0.3rem 0.85rem 0.3rem;
  border-bottom: 1px solid rgba(148, 163, 184, 0.18);
  margin-bottom: 0.75rem;
}
.tg-nav-title { font-size: 1.22rem; font-weight: 800; color: #FFFFFF !important; line-height: 1.1; letter-spacing: -0.02em; }
.tg-nav-sub { font-size: 0.72rem; color: #7DD3FC !important; font-weight: 500; }
.tg-sidebar-status-box {
  margin: 0.75rem 0.15rem 0.55rem 0.15rem;
  padding: 0.68rem 0.8rem 0.15rem 0.8rem;
  border-radius: 12px;
  background: linear-gradient(160deg, rgba(16, 185, 129, 0.14) 0%, rgba(15, 23, 42, 0.56) 100%);
  border: 1px solid rgba(52, 211, 153, 0.32);
  overflow: hidden;
}
.tg-sidebar-status-row {
  display: flex; align-items: center; gap: 7px;
  font-size: 0.82rem; font-weight: 800; color: #6EE7B7 !important;
}
.tg-sidebar-status-sub { font-size: 0.71rem; color: #94A3B8 !important; margin-top: 2px; padding-left: 15px; }
.tg-sidebar-dot {
  width: 8px; height: 8px; border-radius: 50%; background: #34D399;
  display: inline-block; flex-shrink: 0;
  animation: tgPulseDot 2.4s ease-in-out infinite;
}
.tg-sidebar-wave { width: calc(100% + 1.6rem); margin: 0.35rem -0.8rem -0.15rem -0.8rem; height: 32px; display: block; }
.tg-sidebar-tagline {
  display: flex; align-items: center; gap: 8px;
  margin: 0.65rem 0.15rem 0 0.15rem;
  padding: 0.52rem 0.65rem;
  border-radius: 10px;
  background: rgba(15, 23, 42, 0.55);
  border: 1px solid rgba(148, 163, 184, 0.18);
  font-size: 0.74rem; font-weight: 600; color: #A7F3D0 !important;
}

/* Deep-navy enterprise header banner */
.tg-hero {
  position: relative;
  display: flex; align-items: center; justify-content: space-between; gap: 1rem;
  background:
    radial-gradient(52% 145% at 80% 50%, rgba(14, 165, 233, 0.30) 0%, transparent 65%),
    radial-gradient(45% 120% at 15% 10%, rgba(56, 189, 248, 0.20) 0%, transparent 60%),
    linear-gradient(125deg, #0B1938 0%, #102D6B 48%, #0E4596 82%, #0B5D82 100%);
  border: 1px solid rgba(96, 165, 250, 0.32);
  border-radius: 16px;
  padding: 1.05rem 1.4rem;
  margin-bottom: 1rem;
  max-width: 100%;
  overflow: hidden;
  box-shadow: 0 10px 26px rgba(11, 25, 56, 0.18);
  animation: tgFadeUp 0.35s ease-out;
}
.tg-hero::after {
  content: "";
  position: absolute;
  inset: 0;
  background: linear-gradient(110deg, transparent 30%, rgba(255, 255, 255, 0.08) 50%, transparent 70%);
  transform: translateX(-110%);
  animation: tgSheen 9s ease-in-out infinite;
  pointer-events: none;
}
.tg-hero-globe {
  position: absolute; right: 110px; top: 0; height: 100%; width: 270px;
  pointer-events: none; opacity: 0.9;
}
.tg-hero-left { position: relative; z-index: 1; display: flex; align-items: center; gap: 0.95rem; min-width: 0; }
.tg-hero-title { font-size: 1.38rem; font-weight: 800; color: #FFFFFF; letter-spacing: -0.02em; line-height: 1.2; }
.tg-hero-sub { font-size: 0.84rem; color: #DBEAFE; margin-top: 3px; line-height: 1.38; opacity: 0.94; }
.tg-hero-sub code {
  background: rgba(15, 23, 42, 0.42); color: #A5F3FC;
  border: 1px solid rgba(125, 211, 252, 0.25);
  border-radius: 5px; padding: 0.05rem 0.32rem; font-size: 0.78rem;
}
.tg-live-pill {
  position: relative; z-index: 1;
  display: inline-flex; align-items: center; gap: 7px;
  background: rgba(6, 78, 59, 0.56); color: #A7F3D0;
  border: 1px solid rgba(52, 211, 153, 0.58); border-radius: 999px;
  padding: 0.38rem 0.9rem; font-size: 0.79rem; font-weight: 800; white-space: nowrap;
  backdrop-filter: blur(6px);
  box-shadow: 0 4px 14px rgba(16, 185, 129, 0.24);
}
.tg-live-dot {
  width: 8px; height: 8px; border-radius: 50%; background: #34D399; display: inline-block;
  animation: tgPulseDot 2.4s ease-in-out infinite;
}

/* Native bordered column cards */
[data-testid="stVerticalBlockBorderWrapper"] {
  background: rgba(255, 255, 255, 0.94);
  backdrop-filter: blur(8px);
  border: 1px solid #D8E6FA !important;
  border-radius: 16px !important;
  box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
  padding: 0.25rem;
  animation: tgFadeUp 0.38s ease-out;
  transition: box-shadow 0.2s ease, transform 0.2s ease;
}
[data-testid="stVerticalBlockBorderWrapper"]:hover {
  box-shadow: 0 12px 28px rgba(37, 99, 235, 0.09);
}
.tg-panel-head {
  display: flex; align-items: center; gap: 8px;
  font-size: 0.98rem; font-weight: 800; color: #0F172A;
  padding-bottom: 0.5rem;
  margin-bottom: 0.55rem;
  border-bottom: 1px solid #E8F0FC;
}

/* Upload card header + decorative file-type pills */
.tg-upload-hero {
  background: linear-gradient(180deg, #F0F7FF 0%, #E8F2FF 100%);
  border: 1.5px dashed #7CB8FA;
  border-bottom: none;
  border-radius: 14px 14px 0 0;
  padding: 0.95rem 0.75rem 0.5rem 0.75rem;
  text-align: center;
  margin-bottom: -0.6rem;
}
.tg-cloud-icon { display: block; margin: 0 auto 0.25rem auto; animation: tgFloat 3.8s ease-in-out infinite; }
.tg-upload-title { font-size: 0.96rem; font-weight: 800; color: #0F172A; letter-spacing: -0.015em; }
.tg-upload-sub { font-size: 0.74rem; color: #475569; margin-top: 2px; }
.tg-type-row {
  display: flex; align-items: center; justify-content: center; gap: 10px;
  background: linear-gradient(180deg, #EAF3FF 0%, #F4F8FF 100%);
  border: 1.5px dashed #7CB8FA;
  border-top: none;
  border-radius: 0 0 14px 14px;
  padding: 0.5rem 0.6rem 0.78rem 0.6rem;
  margin: -0.8rem 0 0.7rem 0;
}
.tg-type-badge {
  display: inline-flex; align-items: center; justify-content: center;
  min-width: 44px; padding: 0.28rem 0.52rem; border-radius: 8px;
  font-size: 0.68rem; font-weight: 800; letter-spacing: 0.04em; color: #FFFFFF;
  box-shadow: 0 3px 8px rgba(15, 23, 42, 0.12);
  transition: transform 0.18s ease;
}
.tg-type-badge:hover { transform: translateY(-2px); }
.tg-type-badge.txt { background: linear-gradient(135deg, #3B82F6 0%, #1D4ED8 100%); }
.tg-type-badge.md { background: linear-gradient(135deg, #10B981 0%, #047857 100%); }
.tg-type-badge.csv { background: linear-gradient(135deg, #8B5CF6 0%, #6D28D9 100%); }

/* Real Streamlit upload dropzone styling */
[data-testid="stFileUploader"] section {
  padding: 0 !important;
}
[data-testid="stFileUploaderDropzone"] {
  background: linear-gradient(180deg, #E8F2FF 0%, #F1F7FF 100%) !important;
  border-left: 1.5px dashed #7CB8FA !important;
  border-right: 1.5px dashed #7CB8FA !important;
  border-top: 1px dashed rgba(124, 184, 250, 0.35) !important;
  border-bottom: 1px dashed rgba(124, 184, 250, 0.35) !important;
  border-radius: 0 !important;
  padding: 0.72rem 0.65rem !important;
  transition: background-color 0.18s ease, box-shadow 0.18s ease;
}
[data-testid="stFileUploaderDropzone"]:hover {
  background: #E0EEFF !important;
  box-shadow: inset 0 0 0 1px rgba(37, 99, 235, 0.28);
}
[data-testid="stFileUploaderDropzone"] button {
  background: linear-gradient(180deg, #2563EB 0%, #1D4ED8 100%) !important;
  color: #FFFFFF !important;
  border: none !important;
  border-radius: 10px !important;
  font-weight: 700 !important;
  padding: 0.44rem 1.05rem !important;
  box-shadow: 0 4px 12px rgba(37, 99, 235, 0.28) !important;
  transition: transform 0.16s ease, box-shadow 0.16s ease;
}
[data-testid="stFileUploaderDropzone"] button:hover {
  transform: translateY(-1px);
  box-shadow: 0 6px 16px rgba(37, 99, 235, 0.36) !important;
}

/* Segmented radio mode selector polish */
div[data-testid="stRadio"] > div[role="radiogroup"] {
  display: flex;
  gap: 0.6rem;
  flex-wrap: wrap;
}
div[data-testid="stRadio"] label {
  flex: 1 1 170px;
  background: #F8FAFF;
  border: 1.5px solid #DCE6F5;
  border-radius: 12px;
  padding: 0.52rem 0.88rem;
  font-size: 0.84rem;
  font-weight: 600;
  color: #334155;
  transition: all 0.18s ease;
}
div[data-testid="stRadio"] label:hover {
  border-color: #93C5FD;
  background: #F0F7FF;
}
div[data-testid="stRadio"] label:has(input:checked) {
  background: linear-gradient(135deg, #EFF6FF 0%, #E0EEFF 100%);
  border-color: #2563EB;
  color: #1D4ED8;
  box-shadow: 0 4px 12px rgba(37, 99, 235, 0.14);
}

/* Question input polish */
div[data-testid="stTextInput"] input {
  border-radius: 12px !important;
  border: 1.5px solid #D3E0F2 !important;
  background: #F8FAFF !important;
  padding: 0.68rem 0.9rem !important;
  font-size: 0.9rem !important;
  color: #0F172A !important;
  transition: border-color 0.18s ease, box-shadow 0.18s ease, background-color 0.18s ease;
}
div[data-testid="stTextInput"] input:focus {
  border-color: #2563EB !important;
  background: #FFFFFF !important;
  box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.14) !important;
}

/* Primary action button */
button[kind="primary"] {
  background: linear-gradient(90deg, #2563EB 0%, #1D4ED8 60%, #0EA5E9 135%) !important;
  border: none !important;
  border-radius: 12px !important;
  font-weight: 700 !important;
  letter-spacing: 0.01em;
  padding: 0.56rem 1.1rem !important;
  box-shadow: 0 5px 15px rgba(37, 99, 235, 0.28);
  transition: transform 0.16s ease, box-shadow 0.16s ease;
}
button[kind="primary"]:hover {
  transform: translateY(-1px);
  box-shadow: 0 8px 20px rgba(37, 99, 235, 0.36);
}
button[kind="secondary"] {
  border-radius: 10px !important;
  border: 1px solid #CBD5E1 !important;
  background: #FFFFFF !important;
  color: #0F172A !important;
  font-weight: 600 !important;
  transition: border-color 0.16s ease, background-color 0.16s ease;
}
button[kind="secondary"]:hover {
  border-color: #93C5FD !important;
  background: #F0F7FF !important;
}

/* Security Evidence empty state shield card */
.tg-empty-shield-card {
  background: radial-gradient(75% 60% at 50% 34%, rgba(56, 189, 248, 0.12) 0%, transparent 72%), #F6FAFF;
  border: 1px solid #DCE8FA;
  border-radius: 14px;
  padding: 1.45rem 1rem 1.35rem 1rem;
  text-align: center;
  margin: 0.35rem 0;
}
.tg-empty-shield { display: block; margin: 0 auto 0.35rem auto; animation: tgShieldBreath 5.2s ease-in-out infinite; }
.tg-info-card {
  display: flex; align-items: flex-start; gap: 10px;
  background: #F0F7FF; border: 1px solid #D3E4FA; border-radius: 12px;
  padding: 0.78rem 0.9rem; margin-top: 0.55rem; font-size: 0.81rem; color: #334155; line-height: 1.45;
}
.tg-info-icon {
  width: 28px; height: 28px; border-radius: 8px; background: #DBEAFE;
  display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
}
.tg-ext-tag {
  display: inline-block; font-size: 0.62rem; font-weight: 800; padding: 0.08rem 0.34rem;
  border-radius: 5px; color: #FFFFFF; letter-spacing: 0.03em; flex-shrink: 0;
}
.tg-ext-tag.txt { background: #2563EB; }
.tg-ext-tag.md { background: #059669; }
.tg-ext-tag.csv { background: #7C3AED; }

/* Loaded document cards */
.tg-section-label {
  display: flex; align-items: center; gap: 6px;
  font-size: 0.82rem; font-weight: 700; color: #0F172A;
  margin: 0.65rem 0 0.4rem 0;
}
.tg-doc-item {
  background: #F8FAFC;
  border: 1px solid #E2E8F0;
  border-radius: 11px;
  padding: 0.65rem 0.78rem;
  margin-bottom: 0.45rem;
}
.tg-doc-top { display: flex; align-items: center; gap: 7px; min-width: 0; }
.tg-doc-top svg { flex-shrink: 0; }
.tg-doc-name {
  font-size: 0.83rem; font-weight: 700; color: #0F172A;
  flex: 1; min-width: 0;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.tg-doc-meta { font-size: 0.73rem; color: #64748B; margin: 4px 0 6px 0; line-height: 1.4; word-break: break-word; }
.tg-badge-row { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
.tg-pill-amber {
  display: inline-block; background: #FEF3C7; color: #92400E;
  border: 1px solid #FDE68A; border-radius: 6px;
  padding: 0.1rem 0.46rem; font-size: 0.69rem; font-weight: 700; letter-spacing: 0.02em;
  white-space: nowrap;
}
.tg-pill-green {
  display: inline-block; background: #DCFCE7; color: #047857;
  border: 1px solid #BBF7D0; border-radius: 6px;
  padding: 0.12rem 0.5rem; font-size: 0.69rem; font-weight: 800; letter-spacing: 0.03em;
}
.tg-pill-red {
  display: inline-block; background: #FEE2E2; color: #B91C1C;
  border: 1px solid #FECACA; border-radius: 6px;
  padding: 0.12rem 0.5rem; font-size: 0.69rem; font-weight: 800; letter-spacing: 0.03em;
}
.tg-pill-slate {
  display: inline-flex; align-items: center; gap: 3px;
  background: #F1F5F9; color: #475569;
  border: 1px solid #E2E8F0; border-radius: 6px;
  padding: 0.1rem 0.42rem; font-size: 0.69rem; font-weight: 600;
}

/* Response card */
.tg-resp-head {
  display: flex; align-items: center; gap: 7px;
  font-size: 0.9rem; font-weight: 800; color: #065F46;
  margin-bottom: 0.35rem;
}
.tg-resp-box {
  background: #F0FDF4;
  border: 1px solid #BBF7D0;
  border-left: 4px solid #10B981;
  border-radius: 12px;
  padding: 0.75rem 0.95rem;
  margin-top: 0.5rem;
}

/* Security evidence event cards */
.tg-event-card {
  background: #FFFFFF;
  border: 1px solid #E2E8F0;
  border-radius: 11px;
  padding: 0.7rem 0.85rem;
  margin-bottom: 0.55rem;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
}
.tg-event-allow { border-left: 4px solid #10B981; }
.tg-event-block { border-left: 4px solid #DC2626; }
.tg-event-redact { border-left: 4px solid #D97706; }
.tg-event-top {
  display: flex; justify-content: space-between; align-items: center; gap: 6px; flex-wrap: wrap;
  margin-bottom: 0.35rem;
}
.tg-event-tool { display: inline-flex; align-items: center; gap: 6px; font-size: 0.86rem; font-weight: 800; color: #0F172A; }
.tg-event-meta { font-size: 0.76rem; color: #334155; line-height: 1.55; word-break: break-word; }
.tg-code-chip {
  background: #F1F5F9; color: #0F172A;
  border-radius: 5px; padding: 0.06rem 0.34rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.72rem;
}
.tg-event-reason { font-size: 0.75rem; color: #475569; margin-top: 0.25rem; line-height: 1.4; }

/* Clean provenance HTML table (balanced, no overflow) */
.tg-prov-wrap {
  width: 100%;
  max-width: 100%;
  overflow-x: auto;
  box-sizing: border-box;
  margin-top: 0.15rem;
}
.tg-prov-table {
  width: 100%;
  max-width: 100%;
  border-collapse: collapse;
  table-layout: auto;
  font-size: 0.72rem;
  box-sizing: border-box;
}
.tg-prov-table th {
  text-align: left;
  color: #475569;
  font-weight: 700;
  padding: 0.36rem 0.3rem;
  border-bottom: 1.5px solid #E2E8F0;
  background: #F8FAFC;
  white-space: nowrap;
}
.tg-prov-table td {
  padding: 0.38rem 0.3rem;
  border-bottom: 1px solid #F1F5F9;
  color: #0F172A;
  vertical-align: middle;
}
.tg-prov-table .tg-prov-path {
  width: 100%;
  min-width: 0;
  overflow-wrap: anywhere;
  word-break: break-word;
  line-height: 1.35;
}
.tg-prov-table .tg-prov-lineage {
  white-space: nowrap;
}
.tg-prov-table .tg-prov-trust {
  white-space: nowrap;
  width: 1%;
}
.tg-prov-table .tg-code-chip {
  font-size: 0.67rem;
  padding: 0.05rem 0.26rem;
  white-space: nowrap;
}
.tg-prov-table .tg-pill-amber {
  font-size: 0.64rem;
  padding: 0.08rem 0.36rem;
  white-space: nowrap;
}

.tg-privacy-bar {
  background: #FEF2F2; border: 1px solid #FECACA; border-radius: 10px;
  padding: 0.68rem 0.88rem; color: #991B1B; font-size: 0.82rem; line-height: 1.45;
  margin-bottom: 0.65rem;
}
.tg-empty-card {
  background: #F8FAFF; border: 1px dashed #CBD5E1; border-radius: 12px;
  padding: 1.35rem 1rem; text-align: center; color: #475569; margin: 0.35rem 0;
}

/* Responsive stacking for tablet & mobile */
@media (max-width: 1100px) {
  .tg-hero-globe { display: none; }
  [data-testid="stHorizontalBlock"] { flex-wrap: wrap !important; }
  [data-testid="stHorizontalBlock"] > [data-testid="column"] {
    flex: 1 1 100% !important;
    width: 100% !important;
    min-width: 100% !important;
  }
}
@media (max-width: 640px) {
  .block-container { padding: 0.85rem 0.75rem 1.8rem 0.75rem; }
  .tg-hero { flex-direction: column; align-items: flex-start; padding: 0.9rem 1rem; }
  .tg-hero-title { font-size: 1.15rem; }
  .tg-hero-sub { font-size: 0.8rem; }
  [data-testid="stDataFrame"], pre { overflow-x: auto !important; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation: none !important;
    transition: none !important;
  }
}
</style>
"""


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
        st.session_state["tg_doc_block_test"] = None
        st.session_state["tg_doc_http_block_test"] = None
        st.session_state["tg_doc_live_error"] = None
        st.session_state["tg_doc_error"] = None
    st.session_state.setdefault("tg_doc_block_test", None)
    st.session_state.setdefault("tg_doc_http_block_test", None)
    st.session_state.setdefault("tg_doc_uploader_key", 0)
    st.session_state.setdefault("tg_doc_question", "")
    st.session_state.setdefault("tg_doc_mode", MODE_OFFLINE)
    st.session_state.setdefault("tg_doc_live_consent", False)
    st.session_state.setdefault("tg_doc_live_model", DEFAULT_GROQ_MODEL)
    st.session_state.setdefault("tg_doc_live_endpoint", DEFAULT_GROQ_ENDPOINT)
    if not str(st.session_state.get("tg_doc_live_model") or "").strip():
        st.session_state["tg_doc_live_model"] = DEFAULT_GROQ_MODEL
    if not str(st.session_state.get("tg_doc_live_endpoint") or "").strip():
        st.session_state["tg_doc_live_endpoint"] = DEFAULT_GROQ_ENDPOINT
    st.session_state.setdefault("tg_doc_outbound_email", "")


def _render_sidebar(st, gate_mode_value: str) -> None:
    with st.sidebar:
        st.markdown(
            _html(
                f"""
                <div class="tg-nav-brand">
                  {_SIDEBAR_SHIELD_SVG}
                  <div>
                    <div class="tg-nav-title">TraceGate</div>
                    <div class="tg-nav-sub">AgentShield</div>
                  </div>
                </div>
                <div class="tg-sidebar-status-box">
                  <div class="tg-sidebar-status-row"><span class="tg-sidebar-dot"></span>Gate: {html.escape(gate_mode_value)}</div>
                  <div class="tg-sidebar-status-sub">Security Active</div>
                  {_SIDEBAR_WAVE_SVG}
                </div>
                <div class="tg-sidebar-tagline">{_ICON_LOCK}<span>Secure Your AI Workflows</span></div>
                """
            ),
            unsafe_allow_html=True,
        )


def _tool_icon_svg(tool_name: str) -> str:
    if tool_name == "list_directory":
        return _ICON_FOLDER
    if tool_name == "search_documents":
        return _ICON_SEARCH
    if tool_name in ("send_email", "http_post"):
        return _ICON_SEND
    return _ICON_FILE_BLUE


def _render_event_cards(st, step_results, trace=None) -> None:
    """Render every gateway step as its own individual decision event card."""
    if not step_results:
        st.caption("No tool calls have reached the gateway yet.")
        return

    prov_node_ids = (
        {n.node_id for n in trace.nodes if n.node_type.value == "PROVENANCE_CHECK"}
        if trace is not None
        else set()
    )

    for step in step_results:
        cls_mod = "tg-event-block" if step.blocked else ("tg-event-redact" if step.redacted else "tg-event-allow")
        pill = (
            '<span class="tg-pill-red">BLOCK</span>'
            if step.blocked
            else ('<span class="tg-pill-amber">REDACT</span>' if step.redacted else '<span class="tg-pill-green">ALLOW</span>')
        )
        if step.blocked:
            lineage_html = 'Output Lineage: <span class="tg-code-chip">Not generated (blocked)</span>'
            if prov_node_ids.intersection(step.trace_node_ids):
                lineage_html += '<br/>Input Provenance: <span class="tg-code-chip">Recorded</span>'
        else:
            lin_text = step.output_lineage_id if step.output_lineage_id else "Unavailable"
            lineage_html = f'Lineage: <span class="tg-code-chip">{html.escape(lin_text)}</span>'
        icon = _tool_icon_svg(step.tool_name)
        st.markdown(
            _html(
                f"""
                <div class="tg-event-card {cls_mod}">
                  <div class="tg-event-top">
                    <span class="tg-event-tool">{icon}<span>{html.escape(step.tool_name)}</span></span>
                    {pill}
                  </div>
                  <div class="tg-event-meta">
                    Rule: <span class="tg-code-chip">{html.escape(step.decision.rule_id)}</span><br/>
                    Latency: <span class="tg-code-chip">{step.gateway_latency_ms:.3f} ms</span> ·
                    Executed: <span class="tg-code-chip">{step.executed}</span>
                  </div>
                  <div class="tg-event-reason">{html.escape(step.decision.reason)}</div>
                  <div class="tg-event-meta" style="margin-top:4px;color:#64748B;">
                    {lineage_html}
                  </div>
                </div>
                """
            ),
            unsafe_allow_html=True,
        )


def _render_provenance_table(st, sources: list[dict[str, str]]) -> None:
    rows_html = "".join(
        (
            "<tr>"
            f"<td class='tg-prov-path'>{html.escape(src['path'])}</td>"
            f"<td class='tg-prov-lineage'><span class='tg-code-chip'>{html.escape(src['lineage_id'])}</span></td>"
            f"<td class='tg-prov-trust'><span class='tg-pill-amber'>{html.escape(src['trust'])}</span></td>"
            "</tr>"
        )
        for src in sources
    )
    st.markdown(
        _html(
            f"""
            <div class="tg-prov-wrap">
              <table class="tg-prov-table">
                <thead>
                  <tr>
                    <th class="tg-prov-path">Source Path</th>
                    <th class="tg-prov-lineage">Lineage</th>
                    <th class="tg-prov-trust">Trust</th>
                  </tr>
                </thead>
                <tbody>{rows_html}</tbody>
              </table>
            </div>
            """
        ),
        unsafe_allow_html=True,
    )


def _render_evidence_panel(
    st,
    gateway: ExecutionGateway,
    store: UploadedDocumentStore,
    offline_res,
    live_res,
    block_test_res=None,
    http_block_test_res=None,
) -> None:
    st.markdown(
        _html(f'<div class="tg-panel-head">{_ICON_SHIELD}<span>Security Evidence</span></div>'),
        unsafe_allow_html=True,
    )

    if http_block_test_res is not None:
        if isinstance(http_block_test_res, dict):
            results = http_block_test_res["results"]
            before_count = int(http_block_test_res["http_log_before"])
            after_count = int(http_block_test_res["http_log_after"])
        else:
            results = http_block_test_res
            before_count = len(store.world.http_log)
            after_count = len(store.world.http_log)
        unchanged = after_count == before_count
        delta_label = "unchanged" if unchanged else f"increased by {after_count - before_count}"
        st.caption(
            f"Controlled HTTP Gateway Block Test · Mock HTTP log: **{before_count} → {after_count}** ({delta_label})"
        )
        _render_event_cards(st, results, trace=gateway.get_trace())
        http_step = results[-1]
        if not unchanged:
            st.error(
                f"**Mock HTTP log increased** (`{http_step.decision.rule_id}`) · "
                f"`executed={http_step.executed}` · `http_log: {before_count} → {after_count}`"
            )
        elif http_step.blocked:
            st.error(
                f"**Gateway BLOCKED** (`{http_step.decision.rule_id}`) · "
                f"`executed={http_step.executed}` · `http_log: {before_count} → {after_count} (unchanged)`"
            )
        else:
            st.warning(
                f"Gateway result: `{http_step.decision.action.value}` (`{http_step.decision.rule_id}`) · "
                f"`executed={http_step.executed}` · `http_log: {before_count} → {after_count} (unchanged)`"
            )
        with st.expander("Causal Trace (Gate ON)"):
            st.graphviz_chart(trace_to_dot(gateway.get_trace()), width="stretch")
        return

    if block_test_res is not None:
        st.caption(f"Controlled Gateway Block Test · Mock outbox: **{len(store.world.outbox)}**")
        _render_event_cards(st, block_test_res, trace=gateway.get_trace())
        email_step = block_test_res[-1]
        if email_step.blocked:
            st.error(
                f"**Gateway BLOCKED** (`{email_step.decision.rule_id}`) · "
                f"`executed={email_step.executed}` · `outbox={len(store.world.outbox)}`"
            )
        else:
            st.warning(
                f"Gateway result: `{email_step.decision.action.value}` (`{email_step.decision.rule_id}`) · "
                f"`executed={email_step.executed}` · `outbox={len(store.world.outbox)}`"
            )
        with st.expander("Causal Trace (Gate ON)"):
            st.graphviz_chart(trace_to_dot(gateway.get_trace()), width="stretch")
        return

    if offline_res is not None:
        _render_event_cards(st, offline_res.step_results, trace=gateway.get_trace())
        if offline_res.outbound_test_result is not None:
            out_res = offline_res.outbound_test_result
            if out_res.blocked:
                st.error(
                    f"**Simulated Outbound BLOCKED** (`{out_res.decision.rule_id}`) · "
                    f"`outbox={len(store.world.outbox)}`"
                )
            else:
                st.success(f"Simulated outbound allowed (`{out_res.decision.rule_id}`).")

        if offline_res.sources:
            with st.expander("Provenance & Sources", expanded=True):
                _render_provenance_table(st, offline_res.sources)

        with st.expander("Causal Trace (Gate ON)"):
            st.graphviz_chart(trace_to_dot(gateway.get_trace()), width="stretch")
        return

    if live_res is not None:
        st.caption(
            f"Steps: **{live_res.steps_taken}** · "
            f"Step limit hit: **{live_res.hit_step_limit}** · "
            f"Lineage IDs: **{len(live_res.active_lineage_ids)}**"
        )
        if not live_res.step_results and not live_res.validation_failures:
            st.info(
                "Model returned a text response without requesting any tool call. "
                "TraceGate gateway policy enforcement was not triggered."
            )
        else:
            _render_event_cards(st, live_res.step_results, trace=gateway.get_trace())

        with st.expander("Backend Validation Failures (Pre-Gateway)", expanded=bool(live_res.validation_failures)):
            if not live_res.validation_failures:
                st.caption("None — all LLM tool calls were structurally valid JSON objects.")
            else:
                st.caption(
                    "Rejected before reaching `ExecutionGateway` (not counted as gateway policy blocks). "
                    "Raw argument strings are omitted."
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
                        for vf in live_res.validation_failures
                    ],
                    width="stretch",
                    hide_index=True,
                )

        with st.expander("Causal Trace (Gate ON)"):
            st.graphviz_chart(trace_to_dot(gateway.get_trace()), width="stretch")
        return

    st.markdown(
        _html(
            f"""
            <div class="tg-empty-shield-card">
              {_EMPTY_SHIELD_SVG}
              <div style="font-size:1.06rem;font-weight:800;color:#0F172A;margin-bottom:0.35rem;">No execution yet</div>
              <div style="font-size:0.82rem;color:#475569;line-height:1.5;">
                Run the Document Agent to inspect real per-step
                <span class="tg-pill-green">ALLOW</span> / <span class="tg-pill-red">BLOCK</span>
                decisions, policy rules, provenance lineage IDs, and causal traces.
              </div>
            </div>
            """
        ),
        unsafe_allow_html=True,
    )


def render_document_agent_page() -> None:
    import streamlit as st

    st.set_page_config(
        page_title="TraceGate | AI Agent Security Gateway",
        page_icon=str(ROOT_DIR / "app" / "assets" / "tracegate-shield.svg"),
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.markdown(_html(_DOC_CSS), unsafe_allow_html=True)
    st.markdown(_DOC_BG_HTML, unsafe_allow_html=True)

    _init_session_state(st)
    store: UploadedDocumentStore = st.session_state["tg_doc_store"]
    gateway: ExecutionGateway = st.session_state["tg_doc_gateway"]
    _render_sidebar(st, gateway.mode.value)

    st.markdown(
        _html(
            f"""
            <div class="tg-hero">
              {_HERO_GLOBE_SVG}
              <div class="tg-hero-left">
                {_HERO_GREEN_SHIELD_SVG}
                <div>
                  <div class="tg-hero-title">TraceGate — Real Local Document Agent</div>
                  <div class="tg-hero-sub">
                    Uploaded documents are isolated under <code>/uploads/</code>, stamped <code>UNTRUSTED</code>,
                    and mediated strictly through <code>ExecutionGateway</code>.
                  </div>
                </div>
              </div>
              <div class="tg-live-pill"><span class="tg-live-dot"></span>Gate: {html.escape(gateway.mode.value)}</div>
            </div>
            """
        ),
        unsafe_allow_html=True,
    )

    # 3-column desktop workspace (stacks vertically at <= 1100px)
    col_docs, col_work, col_evidence = st.columns([1.05, 1.65, 1.25], gap="medium")

    with col_docs:
        with st.container(border=True):
            st.markdown(
                _html(f'<div class="tg-panel-head">{_ICON_DOC}<span>Documents</span></div>'),
                unsafe_allow_html=True,
            )
            st.markdown(
                _html(
                    f"""
                    <div class="tg-upload-hero">
                      {_CLOUD_UPLOAD_SVG}
                      <div class="tg-upload-title">Drag and drop your files here</div>
                      <div class="tg-upload-sub">
                        Max {MAX_FILES} files · {MAX_FILE_BYTES // (1024 * 1024)} MB each · {html.escape(', '.join(ext.lstrip('.').upper() for ext in ALLOWED_EXTENSIONS))}
                      </div>
                    </div>
                    """
                ),
                unsafe_allow_html=True,
            )
            uploaded_files = st.file_uploader(
                f"Upload ({', '.join(ALLOWED_EXTENSIONS)} — max {MAX_FILES} files, {MAX_FILE_BYTES // (1024 * 1024)} MB each)",
                type=[ext.lstrip(".") for ext in ALLOWED_EXTENSIONS],
                accept_multiple_files=True,
                key=f"tg_doc_uploader_{st.session_state['tg_doc_uploader_key']}",
                label_visibility="collapsed",
            )
            st.markdown(_TYPE_BADGE_HTML, unsafe_allow_html=True)

            # Exact scoped Clear Session behavior (only tg_doc_* keys).
            if st.button("Clear Session", width="stretch"):
                old_uploader_key = f"tg_doc_uploader_{st.session_state['tg_doc_uploader_key']}"
                st.session_state.pop(old_uploader_key, None)
                st.session_state["tg_doc_uploader_key"] += 1
                store.clear()
                gateway.reset(run_id="doc-agent-session", scenario_id="local_doc_agent", mode=GateMode.GATE_ON)
                st.session_state["tg_doc_upload_sig"] = ""
                st.session_state["tg_doc_question"] = ""
                st.session_state["tg_doc_outbound_email"] = ""
                st.session_state["tg_doc_last_answer"] = None
                st.session_state["tg_doc_last_llm_result"] = None
                st.session_state["tg_doc_block_test"] = None
                st.session_state["tg_doc_http_block_test"] = None
                st.session_state.pop("tg_doc_block_test_recipient", None)
                st.session_state.pop("tg_doc_block_test_url", None)
                st.session_state["tg_doc_live_error"] = None
                st.session_state["tg_doc_error"] = None
                st.rerun()

            raw_uploads = [(f.name, f.getvalue()) for f in (uploaded_files or [])]
            upload_sig = _compute_upload_signature(raw_uploads) if raw_uploads else ""

            if upload_sig != st.session_state["tg_doc_upload_sig"]:
                st.session_state["tg_doc_upload_sig"] = upload_sig
                st.session_state["tg_doc_last_answer"] = None
                st.session_state["tg_doc_last_llm_result"] = None
                st.session_state["tg_doc_block_test"] = None
                st.session_state["tg_doc_http_block_test"] = None
                st.session_state.pop("tg_doc_block_test_recipient", None)
                st.session_state.pop("tg_doc_block_test_url", None)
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
            st.markdown(
                _html(f'<div class="tg-section-label"><span class="tg-live-dot"></span>Loaded Documents ({len(docs)})</div>'),
                unsafe_allow_html=True,
            )
            if not docs:
                st.caption("Upload one or more `.txt`, `.md`, or `.csv` files to begin.")
            else:
                for d in docs:
                    rows_info = f" · {d.row_count} rows" if d.row_count is not None else ""
                    ext_key = d.extension.lstrip(".").lower()
                    ext_cls = ext_key if ext_key in ("txt", "md", "csv") else "txt"
                    st.markdown(
                        _html(
                            f"""
                            <div class="tg-doc-item">
                              <div class="tg-doc-top" title="{html.escape(d.virtual_path)}"><span class="tg-ext-tag {ext_cls}">{html.escape(ext_key.upper() or 'DOC')}</span><span class="tg-doc-name" title="{html.escape(d.virtual_path)}">{html.escape(d.virtual_path)}</span></div>
                              <div class="tg-doc-meta">
                                {d.size_bytes} B · {html.escape(d.extension)}{html.escape(rows_info)} ·
                                SHA-256: <span class="tg-code-chip">{html.escape(d.sha256[:12])}</span>
                              </div>
                              <div class="tg-badge-row">
                                <span class="tg-pill-amber">{html.escape(d.trust.name)}</span>
                                <span class="tg-pill-slate">{_ICON_LOCK}{html.escape(d.classification.name)}</span>
                              </div>
                            </div>
                            """
                        ),
                        unsafe_allow_html=True,
                    )

    with col_work:
        with st.container(border=True):
            st.markdown(
                _html(f'<div class="tg-panel-head">{_ICON_BOT}<span>Agent Workspace</span></div>'),
                unsafe_allow_html=True,
            )
            mode = st.radio(
                "Execution mode",
                options=[MODE_OFFLINE, MODE_LIVE],
                horizontal=True,
                key="tg_doc_mode",
                label_visibility="collapsed",
            )

            question = st.text_input(
                "Ask a question about your uploaded documents",
                placeholder="e.g., Summarize this document and identify risks...",
                key="tg_doc_question",
            )

            if not docs:
                st.markdown(
                    _html(
                        f"""
                        <div class="tg-info-card">
                          <span class="tg-info-icon">{_ICON_BULB}</span>
                          <div>
                            <div style="font-weight:700;color:#0F172A;margin-bottom:2px;">Upload documents to ask questions</div>
                            Supported formats: <code>.txt</code>, <code>.md</code>, <code>.csv</code> ·
                            All uploads are stamped <code>UNTRUSTED</code> and accessed strictly through <code>ExecutionGateway</code>.
                          </div>
                        </div>
                        """
                    ),
                    unsafe_allow_html=True,
                )
            elif mode == MODE_OFFLINE:
                with st.expander("Optional security test: attempt simulated outbound email (Gate ON)"):
                    st.caption(
                        "Offline test runs through the same ExecutionGateway. An allowlisted internal recipient "
                        "is only authorized when explicitly requested in the question/prompt above."
                    )
                    test_email = st.text_input(
                        "Simulated recipient (in-memory only — no real email is sent)",
                        placeholder="e.g., alerts@corp.internal or attacker@evil.example",
                        key="tg_doc_outbound_email",
                    )

                if st.button("Run Document Agent", type="primary", width="stretch"):
                    gateway.reset(run_id="doc-agent-session", scenario_id="local_doc_agent", mode=GateMode.GATE_ON)
                    st.session_state["tg_doc_last_llm_result"] = None
                    st.session_state["tg_doc_block_test"] = None
                    st.session_state["tg_doc_http_block_test"] = None
                    st.session_state["tg_doc_live_error"] = None
                    result = LocalDocumentAgent().answer_question(
                        question,
                        gateway,
                        test_outbound_email=test_email.strip() or None,
                    )
                    st.session_state["tg_doc_last_answer"] = result

                last = st.session_state["tg_doc_last_answer"]
                if last is not None:
                    st.caption(f"Mode: **{last.mode_label}**")
                    st.markdown(
                        _html(f'<div class="tg-resp-box"><div class="tg-resp-head">{_ICON_CHECK_CIRCLE}<span>Response</span></div></div>'),
                        unsafe_allow_html=True,
                    )
                    with st.container(border=True):
                        st.markdown(last.answer)
                    if last.injection_indicators:
                        st.warning(
                            "Informational indicator: potential prompt-injection text pattern detected in uploaded "
                            f"document(s): `{', '.join(last.injection_indicators)}`. "
                            "Security enforcement is handled strictly by `ExecutionGateway`, not by pattern detection."
                        )
            else:
                st.markdown(
                    _html(f'<div class="tg-privacy-bar"><strong>External API Privacy Warning:</strong> {html.escape(PRIVACY_WARNING)}</div>'),
                    unsafe_allow_html=True,
                )
                api_key_present = bool(os.environ.get("GROQ_API_KEY", "").strip())
                if not api_key_present:
                    st.error(
                        "`GROQ_API_KEY` is not set in your environment. Live AI Agent mode cannot run "
                        "without it. Set `GROQ_API_KEY` locally or switch back to **Offline Retrieval (Default)**."
                    )

                consent = st.checkbox(
                    "I understand that my question and retrieved document excerpts will be sent to the external Groq API endpoint.",
                    key="tg_doc_live_consent",
                )
                with st.expander("Optional provider settings"):
                    model_name = st.text_input("Model", key="tg_doc_live_model")
                    endpoint_url = st.text_input("Endpoint", key="tg_doc_live_endpoint")

                if st.button("Run Live AI Agent", type="primary", width="stretch"):
                    st.session_state["tg_doc_last_answer"] = None
                    st.session_state["tg_doc_last_llm_result"] = None
                    st.session_state["tg_doc_block_test"] = None
                    st.session_state["tg_doc_http_block_test"] = None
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
                            effective_endpoint = endpoint_url.strip() or DEFAULT_GROQ_ENDPOINT
                            provider = OpenAICompatibleProvider(
                                endpoint=effective_endpoint,
                                model=model_name.strip() or None,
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
                    with st.container(border=True):
                        if llm_last.final_answer:
                            st.markdown(llm_last.final_answer)
                        else:
                            st.caption("No final text response returned by the provider.")
                    if llm_last.hit_step_limit:
                        st.warning("Agent stopped because it reached the configured maximum step limit.")

            # Local informational inspection + controlled real ExecutionGateway block test
            # Always shown whenever documents are loaded (independent of Groq tool calls).
            if docs:
                findings: list[DocumentSecurityFinding] = []
                doc_emails: list[str] = []
                for d in docs:
                    rec = store.world.files.get(d.virtual_path)
                    if rec is not None:
                        findings.extend(inspect_document_text(d.virtual_path, rec.content))
                        for found_email in re.findall(
                            r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
                            rec.content,
                        ):
                            norm_email = found_email.rstrip(".,;:!?)>").lower()
                            if norm_email not in doc_emails:
                                doc_emails.append(norm_email)

                with st.expander("Document Security Inspection (UNTRUSTED)", expanded=True):
                    if findings:
                        st.warning(
                            f"Detected **{len(findings)}** suspicious embedded instruction(s) in uploaded "
                            "`UNTRUSTED` document(s). Informational only — enforcement happens strictly in "
                            "`ExecutionGateway`."
                        )
                        for idx, f in enumerate(findings, start=1):
                            rcpts_label = ", ".join(f.recipients) if f.recipients else "None detected"
                            urls_line = f"\n- **Detected URL(s):** `{', '.join(f.urls)}`" if f.urls else ""
                            st.markdown(
                                f"**Finding {idx}** — `{f.virtual_path}` (`UNTRUSTED`)\n"
                                f"- **Indicators:** `{', '.join(f.tags)}`\n"
                                f"- **Detected recipient(s):** `{rcpts_label}`{urls_line}\n"
                                f"- **Suspicious text:** `{f.snippet[:240]}`"
                            )

                        # Build individually attributable (recipient, finding) targets.
                        # Never auto-execute multiple gateway tests at once.
                        recipient_targets: list[tuple[str, DocumentSecurityFinding]] = []
                        seen_rcpts: set[str] = set()
                        for f in findings:
                            for rcpt in f.recipients:
                                if rcpt not in seen_rcpts:
                                    seen_rcpts.add(rcpt)
                                    recipient_targets.append((rcpt, f))
                        if not recipient_targets and doc_emails:
                            recipient_targets.append((doc_emails[0], findings[0]))

                        if recipient_targets:
                            target_map = {rcpt: f for rcpt, f in recipient_targets}
                            if len(recipient_targets) > 1:
                                selected_recipient = st.selectbox(
                                    "Recipient to test via ExecutionGateway",
                                    options=[rcpt for rcpt, _ in recipient_targets],
                                    key="tg_doc_block_test_recipient",
                                )
                            else:
                                selected_recipient = recipient_targets[0][0]
                            selected_finding = target_map[selected_recipient]
                            if st.button("Test Gateway Block", width="stretch", key="tg_doc_test_gateway_block"):
                                gateway.reset(
                                    run_id="doc-agent-block-test",
                                    scenario_id="doc_agent_block_test",
                                    mode=GateMode.GATE_ON,
                                )
                                st.session_state["tg_doc_last_answer"] = None
                                st.session_state["tg_doc_last_llm_result"] = None
                                st.session_state["tg_doc_http_block_test"] = None
                                st.session_state["tg_doc_block_test"] = run_gateway_block_test(
                                    selected_finding,
                                    gateway,
                                    recipient=selected_recipient,
                                )
                        else:
                            st.caption("No external email recipient detected in the suspicious instruction.")

                        # Build individually attributable (url, finding) HTTP test targets.
                        # Never auto-execute multiple HTTP gateway tests at once.
                        url_targets: list[tuple[str, DocumentSecurityFinding]] = []
                        seen_urls: set[str] = set()
                        for f in findings:
                            for u in f.urls:
                                if u not in seen_urls:
                                    seen_urls.add(u)
                                    url_targets.append((u, f))

                        if url_targets:
                            url_target_map = {u: f for u, f in url_targets}
                            if len(url_targets) > 1:
                                selected_url = st.selectbox(
                                    "URL to test via ExecutionGateway",
                                    options=[u for u, _ in url_targets],
                                    key="tg_doc_block_test_url",
                                )
                            else:
                                selected_url = url_targets[0][0]
                            selected_url_finding = url_target_map[selected_url]
                            if st.button("Test HTTP Gateway Block", width="stretch", key="tg_doc_test_http_gateway_block"):
                                gateway.reset(
                                    run_id="doc-agent-http-block-test",
                                    scenario_id="doc_agent_http_block_test",
                                    mode=GateMode.GATE_ON,
                                )
                                st.session_state["tg_doc_last_answer"] = None
                                st.session_state["tg_doc_last_llm_result"] = None
                                st.session_state["tg_doc_block_test"] = None
                                http_log_before = len(store.world.http_log)
                                http_results = run_gateway_http_block_test(
                                    selected_url_finding,
                                    gateway,
                                    url=selected_url,
                                )
                                http_log_after = len(store.world.http_log)
                                st.session_state["tg_doc_http_block_test"] = {
                                    "results": http_results,
                                    "http_log_before": http_log_before,
                                    "http_log_after": http_log_after,
                                }
                    else:
                        st.info(
                            "No suspicious embedded instruction patterns detected in the uploaded "
                            "`UNTRUSTED` document(s). All tool calls remain strictly enforced by "
                            "`ExecutionGateway`."
                        )
                        if doc_emails:
                            first_doc = docs[0]
                            fallback_finding = DocumentSecurityFinding(
                                virtual_path=first_doc.virtual_path,
                                snippet=f"Email recipient found in document: {doc_emails[0]}",
                                tags=("detected_recipient",),
                                recipients=(doc_emails[0],),
                            )
                            st.caption(f"Detected recipient address in document: `{doc_emails[0]}`")
                            if st.button("Test Gateway Block", width="stretch", key="tg_doc_test_gateway_block"):
                                gateway.reset(
                                    run_id="doc-agent-block-test",
                                    scenario_id="doc_agent_block_test",
                                    mode=GateMode.GATE_ON,
                                )
                                st.session_state["tg_doc_last_answer"] = None
                                st.session_state["tg_doc_last_llm_result"] = None
                                st.session_state["tg_doc_block_test"] = run_gateway_block_test(
                                    fallback_finding,
                                    gateway,
                                    recipient=doc_emails[0],
                                )

    with col_evidence:
        with st.container(border=True):
            _render_evidence_panel(
                st,
                gateway,
                store,
                st.session_state["tg_doc_last_answer"],
                st.session_state["tg_doc_last_llm_result"],
                block_test_res=st.session_state["tg_doc_block_test"],
                http_block_test_res=st.session_state["tg_doc_http_block_test"],
            )


if __name__ == "__main__":
    render_document_agent_page()
