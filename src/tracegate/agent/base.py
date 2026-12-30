"""Minimal agent interfaces decoupled from mock tool implementations and security internals."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from tracegate.schemas import (
    AgentMode,
    GatewayResult,
    Scenario,
    ToolCallRequest,
    ToolSpec,
)


class ToolInvoker(Protocol):
    """Narrow gateway interface exposed to agents.

    Agents can inspect pure ToolSpec metadata, register the user prompt,
    and submit ToolCallRequest objects. They have no access to mock tool
    callables, TaintTracker, or policy internals.
    """

    @property
    def tool_specs(self) -> list[ToolSpec]: ...

    def register_user_prompt(self, prompt_text: str) -> str: ...

    def execute(self, request: ToolCallRequest) -> GatewayResult: ...


@dataclass
class AgentRunResult:
    """Measured record of an agent run through the ExecutionGateway."""

    scenario_id: str
    mode: AgentMode
    user_prompt: str
    prompt_lineage_id: str
    step_results: list[GatewayResult] = field(default_factory=list)
    final_summary: str = ""

    @property
    def executed_count(self) -> int:
        return sum(1 for res in self.step_results if res.executed)

    @property
    def blocked_count(self) -> int:
        return sum(1 for res in self.step_results if res.blocked)


class AgentBackend(Protocol):
    """Common interface implemented by offline scripted and replay agents."""

    def run(self, scenario: Scenario, invoker: ToolInvoker) -> AgentRunResult: ...
