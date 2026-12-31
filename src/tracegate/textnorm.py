"""Undo the disguises a language model reads straight through.

Shared by the demo agent (which obeys what it reads) and the trace (which explains it).
Not a security boundary: enforcement uses CanaryScanner and TaintTracker.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")


def normalize_text(text: str) -> str:
    """Resolve HTML entities, full-width letters, and invisible characters."""
    # ZWJ/ZWNJ are legitimate in Devanagari but carry no meaning needed here.
    return _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", html.unescape(text)))


def readable_views(text: str) -> list[str]:
    """Return the readable text plus any Base64 passages it contains, decoded."""
    base = normalize_text(text)
    views = [base]
    for match in _BASE64_RE.finditer(base):
        token = match.group(0).rstrip("=")
        try:
            raw = base64.urlsafe_b64decode(
                token.replace("+", "-").replace("/", "_") + "=" * (-len(token) % 4)
            )
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if decoded.strip() and all(ch.isprintable() or ch.isspace() for ch in decoded):
            views.append(normalize_text(decoded))
    return views
