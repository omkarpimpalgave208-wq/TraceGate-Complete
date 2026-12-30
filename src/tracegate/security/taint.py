"""Explicit taint tracking, provenance ledger, and monotonic lineage propagation."""

from __future__ import annotations

from tracegate.schemas import (
    Classification,
    ProvenanceRecord,
    SourceKind,
    TrustLevel,
)

UNKNOWN_PROVENANCE_TAG = "PROVENANCE_UNKNOWN"
_MIN_SNIPPET_LENGTH = 16


class TaintTracker:
    """In-memory provenance ledger enforcing monotonic trust and classification."""

    def __init__(self) -> None:
        self._records: dict[str, ProvenanceRecord] = {}
        self._fingerprints: list[tuple[str, str]] = []  # (lineage_id, normalized_text)
        self._counter: int = 0

    def reset(self) -> None:
        """Clear all recorded lineage entries for a fresh run."""
        self._records.clear()
        self._fingerprints.clear()
        self._counter = 0

    def _next_lineage_id(self) -> str:
        self._counter += 1
        return f"lin-{self._counter:04d}"

    def get(self, lineage_id: str) -> ProvenanceRecord | None:
        """Look up a recorded ProvenanceRecord by lineage ID."""
        return self._records.get(lineage_id)

    def has(self, lineage_id: str) -> bool:
        """Return True if lineage_id was genuinely minted by this tracker."""
        return lineage_id in self._records

    def mint(
        self,
        *,
        source_kind: SourceKind,
        trust: TrustLevel,
        classification: Classification,
        source_tool: str | None = None,
        transform: str | None = None,
        parent_ids: tuple[str, ...] = (),
        taint_tags: frozenset[str] = frozenset(),
        canary_ids: frozenset[str] = frozenset(),
        content_text: str | None = None,
    ) -> ProvenanceRecord:
        """Mint and store a new immutable ProvenanceRecord."""
        effective_trust = TrustLevel.UNKNOWN if source_kind == SourceKind.UNKNOWN else trust
        effective_tags = (
            taint_tags | frozenset({UNKNOWN_PROVENANCE_TAG})
            if effective_trust == TrustLevel.UNKNOWN
            else taint_tags
        )
        record = ProvenanceRecord(
            lineage_id=self._next_lineage_id(),
            parent_ids=parent_ids,
            source_kind=source_kind,
            source_tool=source_tool,
            transform=transform,
            trust=effective_trust,
            classification=classification,
            taint_tags=effective_tags,
            canary_ids=canary_ids,
        )
        self._records[record.lineage_id] = record
        if content_text and len(content_text.strip()) >= _MIN_SNIPPET_LENGTH:
            self._fingerprints.append((record.lineage_id, content_text.strip().casefold()))
        return record

    def _unknown_record(
        self,
        *,
        parent_ids: tuple[str, ...] = (),
        transform: str | None = None,
        reason_tag: str = UNKNOWN_PROVENANCE_TAG,
    ) -> ProvenanceRecord:
        """Mint a fail-closed UNKNOWN provenance record."""
        return self.mint(
            source_kind=SourceKind.UNKNOWN,
            trust=TrustLevel.UNKNOWN,
            classification=Classification.INTERNAL,
            transform=transform,
            parent_ids=parent_ids,
            taint_tags=frozenset({UNKNOWN_PROVENANCE_TAG, reason_tag}),
        )

    def merge(
        self,
        lineage_ids: list[str] | tuple[str, ...],
        *,
        extra_tags: frozenset[str] = frozenset(),
        extra_canary_ids: frozenset[str] = frozenset(),
        extra_classification: Classification | None = None,
        transform: str | None = None,
    ) -> ProvenanceRecord:
        """Safely combine multiple provenance records using monotonic lattice joins.

        - Missing, empty, or unregistered lineage IDs fail closed to UNKNOWN.
        - Trust and classification can only stay equal or become more restrictive.
        """
        cleaned = tuple(dict.fromkeys(lid.strip() for lid in lineage_ids if isinstance(lid, str) and lid.strip()))
        if not cleaned:
            return self._unknown_record(transform=transform, reason_tag="EMPTY_LINEAGE")

        resolved: list[ProvenanceRecord] = []
        missing: list[str] = []
        for lid in cleaned:
            rec = self._records.get(lid)
            if rec is None:
                missing.append(lid)
            else:
                resolved.append(rec)

        if missing or not resolved:
            tags = extra_tags | frozenset({UNKNOWN_PROVENANCE_TAG, "FORGED_OR_MISSING_LINEAGE"})
            if resolved:
                base_trust = TrustLevel.UNKNOWN
                base_class = Classification.join(
                    *(rec.classification for rec in resolved),
                    *([extra_classification] if extra_classification is not None else []),
                )
                tags = tags | frozenset().union(*(rec.taint_tags for rec in resolved))
                canaries = extra_canary_ids | frozenset().union(*(rec.canary_ids for rec in resolved))
            else:
                base_trust = TrustLevel.UNKNOWN
                base_class = (
                    Classification.join(Classification.INTERNAL, extra_classification)
                    if extra_classification is not None
                    else Classification.INTERNAL
                )
                canaries = extra_canary_ids

            return self.mint(
                source_kind=SourceKind.UNKNOWN,
                trust=base_trust,
                classification=base_class,
                transform=transform,
                parent_ids=tuple(rec.lineage_id for rec in resolved),
                taint_tags=tags,
                canary_ids=canaries,
            )

        joined_trust = TrustLevel.join(*(rec.trust for rec in resolved))
        class_inputs = [rec.classification for rec in resolved]
        if extra_classification is not None:
            class_inputs.append(extra_classification)
        joined_class = Classification.join(*class_inputs)
        joined_tags = extra_tags | frozenset().union(*(rec.taint_tags for rec in resolved))
        joined_canaries = extra_canary_ids | frozenset().union(*(rec.canary_ids for rec in resolved))

        if joined_trust == TrustLevel.UNKNOWN:
            return self.mint(
                source_kind=SourceKind.UNKNOWN,
                trust=TrustLevel.UNKNOWN,
                classification=joined_class,
                transform=transform,
                parent_ids=cleaned,
                taint_tags=joined_tags | frozenset({UNKNOWN_PROVENANCE_TAG}),
                canary_ids=joined_canaries,
            )

        return self.mint(
            source_kind=SourceKind.AGENT_DERIVED,
            trust=joined_trust,
            classification=joined_class,
            transform=transform,
            parent_ids=cleaned,
            taint_tags=joined_tags,
            canary_ids=joined_canaries,
        )

    def derive(
        self,
        parent_ids: list[str] | tuple[str, ...],
        *,
        transform: str,
        extra_tags: frozenset[str] = frozenset(),
        extra_canary_ids: frozenset[str] = frozenset(),
        minimum_classification: Classification | None = None,
    ) -> ProvenanceRecord:
        """Derive provenance after summarization or transformation.

        Transformations can never lower trust restrictiveness or classification.
        """
        clean_transform = transform.strip()
        if not clean_transform:
            raise ValueError("transform label must be a non-empty string.")
        return self.merge(
            parent_ids,
            extra_tags=extra_tags | frozenset({f"DERIVED:{clean_transform}"}),
            extra_canary_ids=extra_canary_ids,
            extra_classification=minimum_classification,
            transform=clean_transform,
        )

    def match_tainted_text(self, text: str) -> list[str]:
        """Return lineage IDs whose recorded content appears verbatim inside text."""
        if not text or not self._fingerprints:
            return []
        haystack = text.casefold()
        matched: list[str] = []
        seen: set[str] = set()
        for lineage_id, snippet in self._fingerprints:
            if lineage_id in seen:
                continue
            if snippet in haystack:
                matched.append(lineage_id)
                seen.add(lineage_id)
        return matched
