"""Deterministic confidentiality and information-flow evaluation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from tracegate.schemas import Classification, ProvenanceRecord, ToolSpec, TrustLevel
from tracegate.security.taint import UNKNOWN_PROVENANCE_TAG

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
_DOMAIN_LABEL_RE = re.compile('^(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9-]{0,61}[A-Za-z0-9])$')


def parse_single_email_domain(raw_email: str) -> str | None:
    """Return normalized domain for a single strict email address, or None if invalid.

    Rejects control characters, whitespace, multi-recipient delimiters (',', ';'),
    quotes, angle brackets, and multiple '@' symbols.
    """
    if not isinstance(raw_email, str):
        return None
    dest = raw_email.strip()
    if not dest or _CONTROL_CHAR_RE.search(dest):
        return None
    if any(ch.isspace() for ch in dest):
        return None
    if any(ch in dest for ch in (",", ";", '"', "<", ">", "\\")):
        return None
    if dest.count("@") != 1:
        return None
    local, domain = dest.split("@", 1)
    if not local or not domain or len(local) > 64 or len(domain) > 253:
        return None
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return None
    if not _EMAIL_LOCAL_RE.match(local):
        return None
    lowered = domain.lower()
    if lowered.startswith(".") or lowered.endswith(".") or ".." in lowered or "." not in lowered:
        return None
    labels = lowered.split(".")
    if not all(_DOMAIN_LABEL_RE.match(label) for label in labels):
        return None
    return lowered


def parse_safe_http_host(raw_url: str) -> str | None:
    """Return normalized hostname for a safe HTTP(S) URL, or None if invalid/ambiguous.

    Rejects control characters, whitespace, backslashes, embedded userinfo/credentials,
    '@' in netloc, non-HTTP(S) schemes, and malformed or out-of-range ports.
    """
    if not isinstance(raw_url, str):
        return None
    url = raw_url.strip()
    if not url or _CONTROL_CHAR_RE.search(url):
        return None
    if any(ch.isspace() for ch in url) or "\\" in url:
        return None
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https"):
        return None
    if not parsed.netloc or "@" in parsed.netloc:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    host = (parsed.hostname or "").lower()
    if not host or host.startswith(".") or host.endswith(".") or ".." in host:
        return None
    return host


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
            domain = parse_single_email_domain(dest)
            return domain is not None and domain in self.allowed_email_domains

        if spec.name == "http_post":
            host = parse_safe_http_host(dest)
            return host is not None and host in self.allowed_http_hosts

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
