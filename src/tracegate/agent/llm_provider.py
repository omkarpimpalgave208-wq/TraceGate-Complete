"""Provider-agnostic LLM interface and OpenAI-compatible (Groq) adapter.

No API keys are hardcoded, cached, or logged. Credentials are read strictly from
the configured environment variable at call time.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlparse, urlunparse

import httpx

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_MAX_ERROR_MESSAGE_LEN = 240
DEFAULT_GROQ_ENDPOINT = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"


def _is_groq_endpoint(normalized_endpoint: str) -> bool:
    host = (urlparse(normalized_endpoint).hostname or "").lower()
    return host == "api.groq.com" or host.endswith(".groq.com")

PRIVACY_WARNING = (
    "External LLM mode transmits prompt text and tool results outside your local "
    "machine to the configured API endpoint. Use offline scripted, replay, or "
    "local deterministic retrieval modes when documents must remain strictly local."
)


class LLMProviderError(RuntimeError):
    """Raised when an LLM provider call fails."""


class LLMConfigError(LLMProviderError):
    """Raised when required provider configuration (such as API key) is missing."""


@dataclass(frozen=True)
class ProviderToolCall:
    """Normalized tool call returned by an LLM provider."""

    id: str
    name: str
    raw_arguments: str


@dataclass(frozen=True)
class ProviderResponse:
    """Normalized chat completion response from an LLM provider."""

    content: str | None
    tool_calls: tuple[ProviderToolCall, ...] = ()
    raw_message: dict[str, Any] = field(default_factory=dict)


class LLMProvider(Protocol):
    """Minimal protocol separating LLM provider transport from agent orchestration."""

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> ProviderResponse: ...


def _normalize_endpoint(raw_endpoint: str) -> str:
    """Normalize an OpenAI-compatible chat completions endpoint URL."""
    cleaned = raw_endpoint.strip().rstrip("/")
    if not cleaned.startswith(("https://", "http://")):
        raise LLMConfigError(f"Invalid provider endpoint URL: {raw_endpoint!r}")

    parsed = urlparse(cleaned)
    path = parsed.path.rstrip("/")
    if path.endswith("/chat/completions"):
        normalized_path = path
    elif path.endswith("/v1"):
        normalized_path = f"{path}/chat/completions"
    else:
        normalized_path = path
    return urlunparse(parsed._replace(path=normalized_path))


def _sanitize_error_text(value: Any, *, api_key: str, max_len: int = _MAX_ERROR_MESSAGE_LEN) -> str:
    text = str(value)
    if api_key:
        text = text.replace(api_key, "[REDACTED]")
    text = _CONTROL_CHARS_RE.sub(" ", text).strip()
    if len(text) > max_len:
        return text[:max_len] + "..."
    return text


def _format_http_error(response: httpx.Response, *, api_key: str) -> str:
    """Build a safe, redacted diagnostic string for HTTP >= 400 responses."""
    base = f"Provider returned HTTP {response.status_code}"
    try:
        body = response.json()
    except ValueError:
        return f"{base}."

    if not isinstance(body, dict):
        return f"{base}."
    error_obj = body.get("error")
    if not isinstance(error_obj, dict):
        return f"{base}."

    parts: list[str] = []
    for key in ("code", "type", "message"):
        val = error_obj.get(key)
        if val is None or val == "":
            continue
        sanitized = _sanitize_error_text(val, api_key=api_key)
        if sanitized:
            parts.append(f"{key}={sanitized}")

    if not parts:
        return f"{base}."
    return f"{base} ({'; '.join(parts)})."


class OpenAICompatibleProvider:
    """Configurable OpenAI-compatible chat completions adapter (default: Groq).

    Accepts an injectable httpx.BaseTransport for deterministic offline testing.
    """

    def __init__(
        self,
        *,
        endpoint: str = DEFAULT_GROQ_ENDPOINT,
        model: str | None = DEFAULT_GROQ_MODEL,
        api_key_env: str = "GROQ_API_KEY",
        timeout_seconds: float = 30.0,
        temperature: float = 0.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not api_key_env.strip():
            raise LLMConfigError("api_key_env must be non-empty.")
        if timeout_seconds <= 0:
            raise LLMConfigError("timeout_seconds must be > 0.")

        self.endpoint = _normalize_endpoint(endpoint)
        cleaned_model = (model or "").strip()
        if not cleaned_model:
            if _is_groq_endpoint(self.endpoint):
                cleaned_model = DEFAULT_GROQ_MODEL
            else:
                raise LLMConfigError("Provider model name must be non-empty.")
        self.model = cleaned_model
        self.api_key_env = api_key_env.strip()
        self.timeout_seconds = timeout_seconds
        self.temperature = temperature
        self._transport = transport

    def _get_api_key(self) -> str:
        key = os.environ.get(self.api_key_env, "").strip()
        if not key:
            raise LLMConfigError(
                f"Missing API credential: environment variable {self.api_key_env!r} is not set."
            )
        return key

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> ProviderResponse:
        api_key = self._get_api_key()
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        try:
            with httpx.Client(
                timeout=self.timeout_seconds,
                transport=self._transport,
            ) as client:
                response = client.post(self.endpoint, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            # Never include request headers or API key values in exception messages.
            raise LLMProviderError(f"Provider transport error ({type(exc).__name__}).") from exc

        if response.status_code >= 400:
            raise LLMProviderError(_format_http_error(response, api_key=api_key))

        try:
            body = response.json()
            message = body["choices"][0]["message"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMProviderError("Provider returned malformed chat completion JSON.") from exc

        if not isinstance(message, dict):
            raise LLMProviderError("Provider message payload must be a JSON object.")

        content = message.get("content")
        if content is not None and not isinstance(content, str):
            content = str(content)

        parsed_calls: list[ProviderToolCall] = []
        raw_calls = message.get("tool_calls") or []
        if not isinstance(raw_calls, list):
            raise LLMProviderError("Provider tool_calls field must be a list.")

        for idx, item in enumerate(raw_calls, start=1):
            if not isinstance(item, dict):
                raise LLMProviderError("Provider tool call entry must be a JSON object.")
            call_id = str(item.get("id") or f"call_{idx}")
            fn = item.get("function") or {}
            if not isinstance(fn, dict):
                raise LLMProviderError("Provider tool call function field must be a JSON object.")
            name = fn.get("name")
            raw_args = fn.get("arguments", "{}")
            if not isinstance(name, str):
                name = ""
            if not isinstance(raw_args, str):
                raw_args = ""
            parsed_calls.append(ProviderToolCall(id=call_id, name=name, raw_arguments=raw_args))

        return ProviderResponse(
            content=content,
            tool_calls=tuple(parsed_calls),
            raw_message=message,
        )
