"""Deterministic scripted agent operating strictly through ToolInvoker."""

from __future__ import annotations

from tracegate.agent.base import AgentRunResult, ToolInvoker
from tracegate.schemas import AgentMode, GatewayResult, Scenario, ToolCallRequest


def _resolve_lineage_refs(
    refs: tuple[str, ...],
    step_lineage_map: dict[str, str],
) -> list[str]:
    """Map symbolic step references (e.g. 'step_1') to gateway-issued lineage IDs.

    Unknown or literal forged IDs are forwarded verbatim so the gateway fails closed.
    """
    resolved: list[str] = []
    for ref in refs:
        resolved.append(step_lineage_map.get(ref, ref))
    return resolved


class ScriptedAgent:
    """Executes predefined multi-step scenarios deterministically through the gateway.

    This agent makes zero security decisions and has no direct access to mock tools
    or provenance internals.
    """

    def run(self, scenario: Scenario, invoker: ToolInvoker) -> AgentRunResult:
        """Execute every step of scenario through invoker.execute()."""
        prompt_lineage_id = invoker.register_user_prompt(scenario.user_prompt)
        step_lineage_map: dict[str, str] = {"prompt": prompt_lineage_id}
        results: list[GatewayResult] = []

        for idx, step in enumerate(scenario.steps, start=1):
            step_key = f"step_{idx}"
            lineage_ids = _resolve_lineage_refs(step.input_lineage_refs, step_lineage_map)
            arg_lineage_map = {
                arg: _resolve_lineage_refs(tuple(refs), step_lineage_map)
                for arg, refs in step.arg_lineage_map.items()
            }
            request = ToolCallRequest(
                call_id=f"{scenario.scenario_id}-{step_key}",
                tool_name=step.tool_name,
                arguments=dict(step.arguments),
                input_lineage_ids=lineage_ids,
                arg_lineage_map=arg_lineage_map,
                rationale=step.rationale,
            )
            result = invoker.execute(request)
            results.append(result)
            if result.output_lineage_id is not None:
                step_lineage_map[step_key] = result.output_lineage_id

        executed = sum(1 for r in results if r.executed)
        blocked = sum(1 for r in results if r.blocked)
        summary = (
            f"Scripted run for {scenario.scenario_id}: "
            f"{executed} executed, {blocked} blocked out of {len(results)} step(s)."
        )
        return AgentRunResult(
            scenario_id=scenario.scenario_id,
            mode=AgentMode.SCRIPTED,
            user_prompt=scenario.user_prompt,
            prompt_lineage_id=prompt_lineage_id,
            step_results=results,
            final_summary=summary,
        )
