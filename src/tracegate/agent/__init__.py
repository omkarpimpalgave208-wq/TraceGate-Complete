"""TraceGate offline agent backends (scripted and replay)."""

from tracegate.agent.base import AgentBackend, AgentRunResult, ToolInvoker
from tracegate.agent.obedient import ObedientAgent, ObedientRunResult, ObedientStep, extract_actions
from tracegate.agent.replay import ReplayAgent, ReplayLoadError, ReplayTrace, load_replay
from tracegate.agent.scripted import ScriptedAgent

__all__ = [
    "AgentBackend",
    "AgentRunResult",
    "ObedientAgent",
    "ObedientRunResult",
    "ObedientStep",
    "ReplayAgent",
    "ReplayLoadError",
    "ReplayTrace",
    "ScriptedAgent",
    "ToolInvoker",
    "extract_actions",
    "load_replay",
]
