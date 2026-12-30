"""Strict YAML policy loader and deterministic policy hashing."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import yaml
from pydantic import ValidationError

from tracegate.schemas import PolicyConfig


class PolicyLoadError(RuntimeError):
    """Raised when a policy file cannot be read, parsed, or validated."""


def load_policy(path: str | Path) -> PolicyConfig:
    """Load and strictly validate a declarative YAML policy file."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyLoadError(f"Policy file not found: {policy_path}")
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyLoadError(f"Failed to parse policy YAML {policy_path}: {exc}") from exc

    if not isinstance(raw_data, dict):
        raise PolicyLoadError(f"Policy root must be a YAML mapping, got {type(raw_data).__name__}.")

    try:
        return PolicyConfig.model_validate(raw_data)
    except ValidationError as exc:
        raise PolicyLoadError(f"Policy validation failed for {policy_path}: {exc}") from exc


def compute_policy_hash(config: PolicyConfig) -> str:
    """Return a deterministic SHA-256 hash of a validated PolicyConfig."""
    payload = json.dumps(config.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
