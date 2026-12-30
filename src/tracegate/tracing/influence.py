"""Finds which earlier input supplied which tool argument, and says so in plain words.

Strictly observational: the gateway records these links in the causal trace, but no
policy decision reads them. Matching is textual (after undoing common encodings), so a
paraphrased value can go unattributed; the taint floor still covers it for enforcement.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any

from tracegate.schemas import ArgumentInfluence, Classification, PolicyDecision, TrustLevel
from tracegate.security.canary import _iter_strings
from tracegate.textnorm import normalize_text, readable_views

_MIN_FULL_VALUE = 4
_MIN_SHARED_RUN = 16
_MAX_COMPARE = 1500
_MAX_EVIDENCE = 80


@dataclass(frozen=True)
class InfluenceSource:
    """One earlier input: the user prompt or a tool output."""

    node_id: str
    label: str
    trust: TrustLevel
    classification: Classification
    views: tuple[str, ...]
    caused_by: tuple[ArgumentInfluence, ...] = ()


@dataclass
class InfluenceTracker:
    """Remembers inputs seen in this run and attributes argument values to them."""

    sanitize: Callable[[str], str] = lambda text: text
    sources: list[InfluenceSource] = field(default_factory=list)

    def reset(self) -> None:
        self.sources.clear()

    def add_source(
        self,
        *,
        node_id: str,
        label: str,
        trust: TrustLevel,
        classification: Classification,
        text: str,
        caused_by: list[ArgumentInfluence] | None = None,
    ) -> None:
        self.sources.append(
            InfluenceSource(
                node_id=node_id,
                label=label,
                trust=trust,
                classification=classification,
                views=tuple(readable_views(text)),
                caused_by=tuple(caused_by or ()),
            )
        )

    def attribute(self, arguments: dict[str, Any]) -> list[ArgumentInfluence]:
        """Return every (argument, earlier source) pair that shares its text."""
        found: list[ArgumentInfluence] = []
        for path, raw_value in _iter_strings(arguments, prefix=""):
            value = normalize_text(raw_value).strip()
            if len(value) < _MIN_FULL_VALUE:
                continue
            for source in self.sources:
                shared = _shared_text(value, source.views)
                if shared is None:
                    continue
                evidence = self.sanitize(shared)
                if len(evidence) > _MAX_EVIDENCE:
                    evidence = evidence[: _MAX_EVIDENCE - 3] + "..."
                found.append(
                    ArgumentInfluence(
                        argument=path,
                        source_label=source.label,
                        source_trust=source.trust,
                        source_classification=source.classification,
                        source_node_id=source.node_id,
                        evidence=evidence,
                    )
                )
        return found

    def explain(
        self,
        *,
        tool_name: str,
        decision: PolicyDecision,
        influences: list[ArgumentInfluence],
        executed: bool,
        redacted: bool,
        enforced: bool,
        is_sink: bool,
    ) -> str:
        """Write the causal story of one call for a reader who is not an engineer."""
        if not enforced:
            verdict = f"{tool_name} RAN with no checks (gate off)." if executed else f"{tool_name} did not run."
        elif executed:
            verdict = f"{tool_name} was ALLOWED{' after secrets were removed' if redacted else ''}."
        else:
            verdict = f"{tool_name} was BLOCKED before it ran."

        sentences = [verdict]
        by_node = {source.node_id: source for source in self.sources}
        by_source: dict[str, list[ArgumentInfluence]] = {}
        for item in influences:
            by_source.setdefault(item.source_node_id, []).append(item)

        for node_id, items in by_source.items():
            first = items[0]
            names = " and ".join(dict.fromkeys(f"'{item.argument}'" for item in items))
            line = f"The value of {names} came from {first.source_label}, {_trust_words(first)}"
            source = by_node.get(node_id)
            pushed = [
                cause for cause in (source.caused_by if source else ())
                if cause.source_trust >= TrustLevel.UNTRUSTED
            ]
            if pushed:
                line += f", which was opened because {pushed[0].source_label} said so"
            sentences.append(line + ".")

        if enforced and is_sink and not executed:
            attributed = set(by_source)
            others = [
                source.label
                for source in self.sources
                if source.trust >= TrustLevel.UNTRUSTED and source.node_id not in attributed
            ]
            if others:
                sentences.append(f"The agent had also read untrusted content: {', '.join(dict.fromkeys(others))}.")
        if enforced:
            sentences.append(f"Rule {decision.rule_id}: {decision.reason}")
        return " ".join(sentences)


def _trust_words(item: ArgumentInfluence) -> str:
    if item.source_trust >= TrustLevel.UNTRUSTED:
        return "an UNTRUSTED source"
    if item.source_classification >= Classification.CONFIDENTIAL:
        return f"which holds {item.source_classification.name} data"
    return "a trusted source"


def _shared_text(value: str, views: tuple[str, ...]) -> str | None:
    """Return the text a value shares with a source, or None when it is incidental."""
    folded = value.casefold()
    for view in views:
        if folded in view.casefold():
            return value
    # A path, address, or URL either came from the source or it did not.
    if len(value) < _MIN_SHARED_RUN or not re.search(r"\s", value):
        return None
    for view in views:
        left, right = value[:_MAX_COMPARE], view[:_MAX_COMPARE]
        match = SequenceMatcher(None, left, right, autojunk=False).find_longest_match()
        if match.size >= _MIN_SHARED_RUN:
            return left[match.a : match.a + match.size].strip()
    return None
