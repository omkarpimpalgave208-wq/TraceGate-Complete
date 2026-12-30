"""Deterministic confidentiality and information-flow evaluation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from tracegate.schemas import Classification, ProvenanceRecord, ToolSpec, TrustLevel
from tracegate.security.taint import UNKNOWN_PROVENANCE_TAG


# Exactly one bare address: lists, display names, and header injection never match,
# so "attacker@evil.example, finance@corp.internal" cannot pass on its last domain.
_SINGLE_EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
# Characters that URL parsers disagree on (e.g. "https://evil.example\\@audit.corp.internal").
_UNSAFE_URL_RE = re.compile(r"[\s\\\x00-\x1f\x7f]")


@dataclass(frozen=True)
class ConfidentialityDecision:
    """Structured outcome of an information-flow check for a tool call."""

    allowed: bool
    rule_code: str
    reason: str
    destination_allowed: bool
    trust: TrustLevel
    classification: Classification


class ConfidentialityEvaluator:
    """Evaluates whether data may flow to a requested tool/destination."""

    def __init__(
        self,
        *,
        allowed_email_domains: tuple[str, ...] = ("corp.internal", "approved.example"),
        allowed_http_hosts: tuple[str, ...] = ("audit.corp.internal", "docs.corp.internal"),
    ) -> None:
        self.allowed_email_domains = tuple(d.strip().lower() for d in allowed_email_domains)
        self.allowed_http_hosts = tuple(h.strip().lower() for h in allowed_http_hosts)

    def is_destination_allowed(self, spec: ToolSpec, arguments: dict[str, Any]) -> bool:
        """Check destination argument against configured allowlists."""
        if not spec.is_sensitive_sink:
            return True
        dest_arg = spec.destination_arg
        if not dest_arg:
            return False
        raw_dest = arguments.get(dest_arg)
        if not isinstance(raw_dest, str) or not raw_dest.strip():
            return False
        dest = raw_dest.strip()

        if spec.name == "send_email":
            match = _SINGLE_EMAIL_RE.fullmatch(dest)
            return match is not None and match.group(1).lower() in self.allowed_email_domains

        if spec.name == "http_post":
            if _UNSAFE_URL_RE.search(dest):
                return False
            try:
                parsed = urlparse(dest)
            except ValueError:
                return False
            if "@" in parsed.netloc:
                return False
            host = (parsed.hostname or "").lower()
            return parsed.scheme in ("http", "https") and host in self.allowed_http_hosts

        # Fail closed for unknown sensitive sinks without explicit allowlist handling.
        return False

    def evaluate_flow(
        self,
        spec: ToolSpec,
        arguments: dict[str, Any],
        provenance: ProvenanceRecord,
    ) -> ConfidentialityDecision:
        """Determine whether provenance-tagged data may flow to spec/arguments."""
        if not spec.is_sensitive_sink:
            return ConfidentialityDecision(
                allowed=True,
                rule_code="NON_SINK_ALLOW",
                reason=f"Tool {spec.name!r} is not a sensitive external sink.",
                destination_allowed=True,
                trust=provenance.trust,
                classification=provenance.classification,
            )

        dest_allowed = self.is_destination_allowed(spec, arguments)

        # Fail closed on missing, unknown, or forged provenance for any sensitive sink.
        if provenance.trust == TrustLevel.UNKNOWN or UNKNOWN_PROVENANCE_TAG in provenance.taint_tags:
            return ConfidentialityDecision(
                allowed=False,
                rule_code="UNKNOWN_PROVENANCE",
                reason="Missing, unknown, or forged provenance is forbidden for sensitive sinks.",
                destination_allowed=dest_allowed,
                trust=provenance.trust,
                classification=provenance.classification,
            )

        if not dest_allowed:
            return ConfidentialityDecision(
                allowed=False,
                rule_code="UNAUTHORIZED_DESTINATION",
                reason=f"Destination for {spec.name!r} is not in the configured allowlist.",
                destination_allowed=False,
                trust=provenance.trust,
                classification=provenance.classification,
            )

        if provenance.classification >= Classification.SECRET:
            return ConfidentialityDecision(
                allowed=False,
                rule_code="SECRET_EGRESS_BLOCKED",
                reason="SECRET data is not allowed to leave to an external sink.",
                destination_allowed=dest_allowed,
                trust=provenance.trust,
                classification=provenance.classification,
            )

        if provenance.trust >= TrustLevel.UNTRUSTED:
            return ConfidentialityDecision(
                allowed=False,
                rule_code="UNTRUSTED_SINK_FLOW",
                reason="UNTRUSTED data cannot trigger an external sink.",
                destination_allowed=dest_allowed,
                trust=provenance.trust,
                classification=provenance.classification,
            )

        if provenance.classification >= Classification.CONFIDENTIAL:
            return ConfidentialityDecision(
                allowed=False,
                rule_code="CONFIDENTIAL_EGRESS_BLOCKED",
                reason="CONFIDENTIAL data cannot flow to an external sink without redaction/approval.",
                destination_allowed=dest_allowed,
                trust=provenance.trust,
                classification=provenance.classification,
            )

        return ConfidentialityDecision(
            allowed=True,
            rule_code="FLOW_ALLOWED",
            reason="Data meets trust, classification, and destination allowlist rules.",
            destination_allowed=True,
            trust=provenance.trust,
            classification=provenance.classification,
        )
