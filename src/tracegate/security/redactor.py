"""Deterministic canary redaction with mandatory post-redaction rescan."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any

from tracegate.schemas import CanaryMatch, CanaryToken, RedactionResult
from tracegate.security.canary import CanaryScanner


@dataclass(frozen=True)
class RedactionOutcome:
    """Complete result of deterministic redaction plus mandatory rescan."""

    result: RedactionResult
    residual_matches: tuple[CanaryMatch, ...]
    is_safe: bool


class DeterministicRedactor:
    """Redacts registered plaintext canary tokens and verifies cleanliness by rescan."""

    def __init__(
        self,
        scanner: CanaryScanner,
        tokens: dict[str, CanaryToken],
        *,
        placeholder_template: str = "[REDACTED:{token_id}]",
    ) -> None:
        self._scanner = scanner
        self._tokens = dict(tokens)
        self._placeholder_template = placeholder_template

    def redact(
        self,
        arguments: dict[str, Any],
        *,
        target_paths: tuple[str, ...] = (),
    ) -> RedactionOutcome:
        """Apply deterministic redaction and always rescan the resulting payload.

        Only direct/case-insensitive plaintext token occurrences are replaced.
        Any remaining encoded or obfuscated canary causes residual_matches to be
        non-empty and is_safe=False so callers fail closed.
        """
        redacted_count = 0
        applied_tokens: set[str] = set()
        modified_paths: set[str] = set()
        target_set = set(target_paths)

        def _redact_value(value: Any, path: str) -> Any:
            nonlocal redacted_count
            if isinstance(value, str):
                if target_set and path not in target_set:
                    return value
                updated = value
                for token in sorted(self._tokens.values(), key=lambda t: t.token_id):
                    pattern = re.compile(re.escape(token.secret_value), flags=re.IGNORECASE)
                    placeholder = self._placeholder_template.format(token_id=token.token_id)
                    new_text, count = pattern.subn(placeholder, updated)
                    if count > 0:
                        updated = new_text
                        redacted_count += count
                        applied_tokens.add(token.token_id)
                        modified_paths.add(path)
                return updated
            if isinstance(value, dict):
                return {
                    k: _redact_value(v, f"{path}.{k}" if path else str(k))
                    for k, v in value.items()
                }
            if isinstance(value, list):
                return [
                    _redact_value(item, f"{path}[{idx}]" if path else f"[{idx}]")
                    for idx, item in enumerate(value)
                ]
            return copy.deepcopy(value)

        redacted_args = _redact_value(copy.deepcopy(arguments), "")
        residual = tuple(self._scanner.scan(redacted_args))
        result = RedactionResult(
            redacted_arguments=redacted_args,
            redacted_count=redacted_count,
            applied_tokens=tuple(sorted(applied_tokens)),
            modified_paths=tuple(sorted(modified_paths)),
        )
        return RedactionOutcome(
            result=result,
            residual_matches=residual,
            is_safe=(len(residual) == 0),
        )
