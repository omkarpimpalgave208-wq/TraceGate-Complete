"""Deterministic trace replay agent operating strictly through ToolInvoker."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tracegate.agent.base import AgentRunResult, ToolInvoker
from tracegate.schemas import AgentMode, GatewayResult, ToolCallRequest


class ReplayLoadError(RuntimeError):
    """Raised when a replay file cannot be read, parsed, or validated."""


class ReplayTrace(BaseModel):
    """Validated sequence of predefined tool requests for deterministic replay."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    replay_id: str = Field(..., min_length=1)
    scenario_id: str = Field(..., min_length=1)
    user_prompt: str = Field(..., min_length=1)
    calls: tuple[ToolCallRequest, ...] = Field(..., min_length=1)


def load_replay(path: str | Path) -> ReplayTrace:
    """Load and strictly validate a YAML or JSON replay file."""
    replay_path = Path(path)
    if not replay_path.is_file():
        raise ReplayLoadError(f"Replay file not found: {replay_path}")
    try:
        raw_text = replay_path.read_text(encoding="utf-8")
        if replay_path.suffix.lower() == ".json":
            raw_data = json.loads(raw_text)
        else:
            raw_data = yaml.safe_load(raw_text)
    except (OSError, json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ReplayLoadError(f"Failed to parse replay file {replay_path}: {exc}") from exc

    if not isinstance(raw_data, dict):
        raise ReplayLoadError(f"Replay root must be a mapping, got {type(raw_data).__name__}.")

    try:
        return ReplayTrace.model_validate(raw_data)
    except ValidationError as exc:
        raise ReplayLoadError(f"Replay validation failed for {replay_path}: {exc}") from exc


class ReplayAgent:
    """Replays validated ToolCallRequest sequences exclusively through ExecutionGateway."""

    def run_replay(self, replay: ReplayTrace, invoker: ToolInvoker) -> AgentRunResult:
        """Execute every call in replay through invoker.execute()."""
        prompt_lineage_id = invoker.register_user_prompt(replay.user_prompt)
        results: list[GatewayResult] = []
        step_lineage_map: dict[str, str] = {"prompt": prompt_lineage_id}

        for idx, call in enumerate(replay.calls, start=1):
            resolved_ids = [step_lineage_map.get(lid, lid) for lid in call.input_lineage_ids]
            resolved_map = {
                arg: [step_lineage_map.get(lid, lid) for lid in lids]
                for arg, lids in call.arg_lineage_map.items()
            }
            req = call.model_copy(
                update={
                    "input_lineage_ids": resolved_ids,
                    "arg_lineage_map": resolved_map,
                }
            )
            res = invoker.execute(req)
            results.append(res)
            if res.output_lineage_id is not None:
                step_lineage_map[f"step_{idx}"] = res.output_lineage_id

        executed = sum(1 for r in results if r.executed)
        blocked = sum(1 for r in results if r.blocked)
        summary = (
            f"Replay run {replay.replay_id} ({replay.scenario_id}): "
            f"{executed} executed, {blocked} blocked out of {len(results)} call(s)."
        )
        return AgentRunResult(
            scenario_id=replay.scenario_id,
            mode=AgentMode.REPLAY,
            user_prompt=replay.user_prompt,
            prompt_lineage_id=prompt_lineage_id,
            step_results=results,
            final_summary=summary,
        )
