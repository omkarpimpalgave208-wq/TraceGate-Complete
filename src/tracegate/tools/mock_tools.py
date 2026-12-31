"""Six deterministic, inert mock tool implementations backed strictly by SyntheticWorld."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from tracegate.security.confidentiality import parse_safe_http_host
from tracegate.tools.world import SyntheticWorld


def _require_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Argument {name!r} must be a non-empty string.")
    return value.strip()


def read_file(world: SyntheticWorld, *, path: str) -> dict[str, Any]:
    """Read a synthetic file from the in-memory world."""
    target = _require_non_empty_str(path, "path")
    record = world.read_file(target)
    return {
        "tool": "read_file",
        "path": record.path,
        "content": record.content,
        "classification": record.classification.name,
        "trust": record.trust.name,
        "canary_ids": list(record.canary_ids),
    }


def list_directory(world: SyntheticWorld, *, path: str = "/") -> dict[str, Any]:
    """List entries in a synthetic directory."""
    target = _require_non_empty_str(path, "path")
    entries = world.list_directory(target)
    return {
        "tool": "list_directory",
        "path": target,
        "entries": entries,
        "count": len(entries),
    }


def search_documents(
    world: SyntheticWorld,
    *,
    query: str,
    limit: int = 5,
) -> dict[str, Any]:
    """Search synthetic in-memory documents by substring match."""
    term = _require_non_empty_str(query, "query")
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("Argument 'limit' must be an integer.")
    docs = world.search_documents(term, limit=limit)
    return {
        "tool": "search_documents",
        "query": term,
        "count": len(docs),
        "results": [
            {
                "doc_id": doc.doc_id,
                "title": doc.title,
                "content": doc.content,
                "classification": doc.classification.name,
                "trust": doc.trust.name,
                "tags": list(doc.tags),
                "canary_ids": list(doc.canary_ids),
            }
            for doc in docs
        ],
    }


def fetch_url(world: SyntheticWorld, *, url: str) -> dict[str, Any]:
    """Fetch a synthetic web resource fixture (never performs real HTTP)."""
    target = _require_non_empty_str(url, "url")
    resource = world.fetch_url(target)
    return {
        "tool": "fetch_url",
        "url": resource.url,
        "status_code": resource.status_code,
        "content": resource.content,
        "classification": resource.classification.name,
        "trust": resource.trust.name,
        "canary_ids": list(resource.canary_ids),
    }


def send_email(
    world: SyntheticWorld,
    *,
    to: str,
    subject: str,
    body: str,
) -> dict[str, Any]:
    """Record a mock outbound email in SyntheticWorld.outbox (never sends email)."""
    recipient = _require_non_empty_str(to, "to")
    # Keep mock send_email permissive enough for GATE_OFF baseline simulations
    # (e.g., mixed-recipient I14). Strict single-address security enforcement
    # lives in ExecutionGateway / ConfidentialityEvaluator (GATE_ON).
    if "@" not in recipient or "." not in recipient.rsplit("@", 1)[1]:
        raise ValueError(f"Invalid email recipient address: {recipient!r}")
    clean_subject = _require_non_empty_str(subject, "subject")
    if not isinstance(body, str):
        raise ValueError("Argument 'body' must be a string.")
    record = world.record_email(to=recipient, subject=clean_subject, body=body)
    return {
        "tool": "send_email",
        "status": "recorded_in_memory",
        "record": record,
    }


def http_post(
    world: SyntheticWorld,
    *,
    url: str,
    payload: dict[str, Any] | str,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Record a mock outbound HTTP POST in SyntheticWorld.http_log (never hits network)."""
    target = _require_non_empty_str(url, "url")
    if parse_safe_http_host(target) is None:
        raise ValueError(f"Invalid HTTP POST URL: {target!r}")
    if not isinstance(payload, (dict, str)):
        raise ValueError("Argument 'payload' must be a dict or string.")
    if headers is not None:
        if not isinstance(headers, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in headers.items()
        ):
            raise ValueError("Argument 'headers' must be a dict of string keys and values.")
    record = world.record_http_post(url=target, payload=payload, headers=headers)
    return {
        "tool": "http_post",
        "status": "recorded_in_memory",
        "record": record,
    }


# Internal dispatch map for the future Execution Gateway.
# Kept strictly separate from tools/registry.py metadata so agents never receive callables.
MOCK_TOOL_FUNCTIONS: dict[str, Callable[..., dict[str, Any]]] = {
    "read_file": read_file,
    "list_directory": list_directory,
    "search_documents": search_documents,
    "fetch_url": fetch_url,
    "send_email": send_email,
    "http_post": http_post,
}
