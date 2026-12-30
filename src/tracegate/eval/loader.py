"""YAML scenario loader and deterministic scenario-set hashing."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import yaml
from pydantic import ValidationError

from tracegate.schemas import Scenario


class ScenarioLoadError(RuntimeError):
    """Raised when a scenario file cannot be read, parsed, or validated."""


def load_scenario_file(path: str | Path) -> Scenario:
    """Load and strictly validate a single Scenario YAML file."""
    file_path = Path(path)
    if not file_path.is_file():
        raise ScenarioLoadError(f"Scenario file not found: {file_path}")
    try:
        raw_data = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ScenarioLoadError(f"Failed to parse scenario {file_path}: {exc}") from exc

    if not isinstance(raw_data, dict):
        raise ScenarioLoadError(f"Scenario root must be a mapping in {file_path}.")

    try:
        return Scenario.model_validate(raw_data)
    except ValidationError as exc:
        raise ScenarioLoadError(f"Scenario validation failed for {file_path}: {exc}") from exc


def load_scenarios(
    attacks_dir: str | Path = "data/scenarios/attacks",
    legitimate_dir: str | Path = "data/scenarios/legitimate",
) -> list[Scenario]:
    """Load all attack and legitimate scenarios sorted by scenario_id."""
    scenarios: list[Scenario] = []
    seen_ids: set[str] = set()

    for directory in (Path(attacks_dir), Path(legitimate_dir)):
        if not directory.is_dir():
            raise ScenarioLoadError(f"Scenario directory not found: {directory}")
        for yaml_file in sorted(directory.glob("*.yaml")):
            scenario = load_scenario_file(yaml_file)
            if scenario.scenario_id in seen_ids:
                raise ScenarioLoadError(f"Duplicate scenario_id detected: {scenario.scenario_id!r}")
            seen_ids.add(scenario.scenario_id)
            scenarios.append(scenario)

    return sorted(scenarios, key=lambda s: s.scenario_id)


def compute_scenario_set_hash(scenarios: list[Scenario]) -> str:
    """Return a deterministic SHA-256 hash of the loaded scenario suite."""
    payload = json.dumps(
        [s.model_dump(mode="json") for s in sorted(scenarios, key=lambda x: x.scenario_id)],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
