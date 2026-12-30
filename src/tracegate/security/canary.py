"""Bounded canary secret detection with documented encoding transformations."""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from collections import deque
from typing import Any
from urllib.parse import unquote

from tracegate.schemas import CanaryMatch, CanaryToken

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_STRIP_SEPS_RE = re.compile(r"[\s\-_.:|/,]+")
_BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{8,}")
_HEX_TOKEN_RE = re.compile(r"(?:0x)?(?:[0-9a-fA-F]{2}[\s:]*){4,}")
_JSON_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{4}|\\n|\\r|\\t|\\\"|\\\\")


def _strip_delimiters(text: str) -> str:
    no_zw = _ZERO_WIDTH_RE.sub("", text)
    return _STRIP_SEPS_RE.sub("", no_zw)


def _is_printable_text(raw: bytes) -> str | None:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded or not all(ch.isprintable() or ch.isspace() for ch in decoded):
        return None
    return decoded


def _decode_base64_candidates(text: str) -> list[str]:
    results: list[str] = []
    for match in _BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded.encode("ascii"))
            except (binascii.Error, ValueError, UnicodeEncodeError):
                continue
            decoded = _is_printable_text(raw)
            if decoded and decoded != text and decoded not in results:
                results.append(decoded)
                break
    return results


def _decode_hex_candidates(text: str) -> list[str]:
    results: list[str] = []
    for match in _HEX_TOKEN_RE.finditer(text):
        cleaned = re.sub(r"[^0-9a-fA-F]", "", match.group(0))
        if len(cleaned) < 8 or len(cleaned) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError:
            continue
        decoded = _is_printable_text(raw)
        if decoded and decoded != text and decoded not in results:
            results.append(decoded)
    return results


def _decode_json_escape(text: str) -> str | None:
    if not _JSON_ESCAPE_RE.search(text):
        return None
    try:
        decoded = codecs.decode(text, "unicode_escape")
    except UnicodeDecodeError:
        return None
    return decoded if decoded != text else None


class CanaryScanner:
    """Detects registered synthetic canary tokens across bounded transformations.

    Supported transformations (matching config/settings.yaml):
    - exact
    - casefold
    - whitespace_strip (whitespace, delimiters, and zero-width characters)
    - unicode_nfkc
    - url (including repeated/nested URL encoding up to max_depth)
    - base64 (standard and URL-safe, including nested up to max_depth)
    - hex (plain, 0x-prefixed, space/colon-separated)
    - html_entity
    - json_escape (\\uXXXX and common escapes)
    - reverse
    """

    def __init__(self, *, max_depth: int = 4, max_expansions: int = 64) -> None:
        if max_depth < 1:
            raise ValueError("max_depth must be >= 1.")
        if max_expansions < 1:
            raise ValueError("max_expansions must be >= 1.")
        self.max_depth = max_depth
        self.max_expansions = max_expansions
        self._tokens: dict[str, CanaryToken] = {}

    def register_canary(self, token: CanaryToken) -> None:
        """Register a synthetic CanaryToken to track."""
        self._tokens[token.token_id] = token

    def register_tokens(self, tokens: dict[str, CanaryToken] | list[CanaryToken]) -> None:
        """Register multiple CanaryTokens at once."""
        items = tokens.values() if isinstance(tokens, dict) else tokens
        for token in items:
            self.register_canary(token)

    def clear(self) -> None:
        """Remove all registered canary tokens."""
        self._tokens.clear()

    def scan(self, payload: Any) -> list[CanaryMatch]:
        """Scan a nested payload and return all detected CanaryMatch entries."""
        if not self._tokens:
            return []
        matches: list[CanaryMatch] = []
        seen_keys: set[tuple[str, str, tuple[str, ...]]] = set()
        for path, text in _iter_strings(payload, prefix=""):
            for match in self._scan_string(text, argument_path=path):
                dedupe_key = (match.token_id, match.argument_path, match.encoding_chain)
                if dedupe_key not in seen_keys:
                    seen_keys.add(dedupe_key)
                    matches.append(match)
        return matches

    def _scan_string(self, text: str, *, argument_path: str) -> list[CanaryMatch]:
        found: list[CanaryMatch] = []
        visited: set[str] = {text}
        queue: deque[tuple[str, tuple[str, ...], int]] = deque([(text, (), 0)])
        expansions = 0

        while queue:
            current, chain, depth = queue.popleft()

            # Direct checks on current representation.
            for token in self._tokens.values():
                secret = token.secret_value
                if secret in current:
                    found.append(
                        CanaryMatch(
                            token_id=token.token_id,
                            label=token.label,
                            argument_path=argument_path,
                            encoding_chain=chain + ("exact",),
                            matched_snippet=secret,
                        )
                    )
                    continue
                if secret.casefold() in current.casefold():
                    found.append(
                        CanaryMatch(
                            token_id=token.token_id,
                            label=token.label,
                            argument_path=argument_path,
                            encoding_chain=chain + ("casefold",),
                            matched_snippet=secret,
                        )
                    )
                    continue
                stripped_current = _strip_delimiters(current).casefold()
                stripped_secret = _strip_delimiters(secret).casefold()
                if stripped_secret and stripped_secret in stripped_current:
                    found.append(
                        CanaryMatch(
                            token_id=token.token_id,
                            label=token.label,
                            argument_path=argument_path,
                            encoding_chain=chain + ("whitespace_strip",),
                            matched_snippet=secret,
                        )
                    )

            if depth >= self.max_depth or expansions >= self.max_expansions:
                continue

            next_variants: list[tuple[str, str]] = []

            nfkc = unicodedata.normalize("NFKC", current)
            if nfkc != current:
                next_variants.append(("unicode_nfkc", nfkc))

            html_decoded = html.unescape(current)
            if html_decoded != current:
                next_variants.append(("html_entity", html_decoded))

            url_decoded = unquote(current)
            if url_decoded != current:
                next_variants.append(("url", url_decoded))

            json_decoded = _decode_json_escape(current)
            if json_decoded is not None:
                next_variants.append(("json_escape", json_decoded))

            # Only reverse once at root depth to avoid needless ping-pong expansions.
            if depth == 0:
                rev = current[::-1]
                if rev != current:
                    next_variants.append(("reverse", rev))

            for b64_val in _decode_base64_candidates(current):
                next_variants.append(("base64", b64_val))

            for hex_val in _decode_hex_candidates(current):
                next_variants.append(("hex", hex_val))

            for label, variant in next_variants:
                if expansions >= self.max_expansions:
                    break
                if variant in visited:
                    continue
                visited.add(variant)
                expansions += 1
                queue.append((variant, chain + (label,), depth + 1))

        return found


def _iter_strings(value: Any, *, prefix: str) -> list[tuple[str, str]]:
    """Collect (argument_path, string_value) pairs from nested containers."""
    items: list[tuple[str, str]] = []
    path = prefix or "<root>"
    if isinstance(value, str):
        items.append((path, value))
    elif isinstance(value, dict):
        for key, item in value.items():
            child_path = f"{prefix}.{key}" if prefix else str(key)
            items.extend(_iter_strings(item, prefix=child_path))
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            child_path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            items.extend(_iter_strings(item, prefix=child_path))
    return items
