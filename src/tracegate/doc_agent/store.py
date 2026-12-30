"""Fail-closed in-memory store for user-uploaded TXT, MD, and CSV documents.

All uploaded content is strictly validated in memory, confined under /uploads/,
isolated from default synthetic evaluation fixtures, and stamped UNTRUSTED.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
import unicodedata
from dataclasses import dataclass

from tracegate.schemas import Classification, TrustLevel
from tracegate.tools.world import SyntheticDocument, SyntheticFile, SyntheticWorld

ALLOWED_EXTENSIONS: tuple[str, ...] = (".txt", ".md", ".csv")
MAX_FILE_BYTES: int = 2 * 1024 * 1024  # 2 MB
MAX_FILES: int = 20
MAX_CSV_ROWS: int = 2000
MAX_CSV_COLS: int = 100

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class DocumentValidationError(ValueError):
    """Raised when an uploaded document fails strict fail-closed validation."""


@dataclass(frozen=True)
class UploadedDocumentInfo:
    """Immutable metadata describing a validated uploaded document."""

    original_name: str
    safe_name: str
    virtual_path: str
    extension: str
    size_bytes: int
    sha256: str
    trust: TrustLevel
    classification: Classification
    row_count: int | None = None


def sanitize_filename(raw_name: str) -> tuple[str, str]:
    """NFKC-normalize and strictly validate an uploaded filename.

    Rejects path separators, traversal sequences, drive letters, unsafe chars,
    and unsupported extensions. Returns (safe_name, lowercase_extension).
    """
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise DocumentValidationError("Filename must be a non-empty string.")
    normalized = unicodedata.normalize("NFKC", raw_name).strip()

    if "\x00" in normalized or any(ord(ch) < 32 for ch in normalized):
        raise DocumentValidationError(f"Filename contains control characters: {raw_name!r}")
    if "/" in normalized or "\\" in normalized or ":" in normalized or ".." in normalized:
        raise DocumentValidationError(f"Unsafe path or traversal sequence rejected in filename: {raw_name!r}")
    if normalized.startswith("."):
        raise DocumentValidationError(f"Hidden/dot filenames are not allowed: {raw_name!r}")
    if not _SAFE_NAME_RE.match(normalized):
        raise DocumentValidationError(
            f"Filename contains disallowed characters: {raw_name!r}. "
            "Use only letters, digits, '.', '_', and '-'."
        )

    dot_idx = normalized.rfind(".")
    if dot_idx <= 0:
        raise DocumentValidationError(f"Filename must have an extension ({', '.join(ALLOWED_EXTENSIONS)}): {raw_name!r}")
    ext = normalized[dot_idx:].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise DocumentValidationError(
            f"Unsupported file format {ext!r} for {raw_name!r}. "
            f"Allowed formats: {', '.join(ALLOWED_EXTENSIONS)}."
        )
    return normalized, ext


def _extract_csv_text(raw_text: str, safe_name: str) -> tuple[str, int]:
    reader = csv.reader(io.StringIO(raw_text, newline=""))
    rows: list[list[str]] = []
    for row_idx, row in enumerate(reader, start=1):
        if row_idx > MAX_CSV_ROWS:
            raise DocumentValidationError(
                f"CSV file {safe_name!r} exceeds maximum allowed rows ({MAX_CSV_ROWS})."
            )
        if len(row) > MAX_CSV_COLS:
            raise DocumentValidationError(
                f"CSV file {safe_name!r} row {row_idx} exceeds maximum allowed columns ({MAX_CSV_COLS})."
            )
        rows.append([cell.strip() for cell in row])

    if not rows:
        raise DocumentValidationError(f"CSV file {safe_name!r} contains no rows.")

    header = rows[0]
    lines = [" | ".join(header)]
    for data_row in rows[1:]:
        pairs = [
            f"{header[i]}: {val}" if i < len(header) and header[i] else val
            for i, val in enumerate(data_row)
            if val
        ]
        if pairs:
            lines.append(" | ".join(pairs))
    return "\n".join(lines), len(rows)


def extract_document_text(safe_name: str, extension: str, raw_bytes: bytes) -> tuple[str, int | None]:
    """Validate raw bytes and extract plain UTF-8 text strictly in memory."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise DocumentValidationError(f"Invalid payload type for {safe_name!r}.")
    data = bytes(raw_bytes)
    if len(data) == 0:
        raise DocumentValidationError(f"File {safe_name!r} is empty.")
    if len(data) > MAX_FILE_BYTES:
        raise DocumentValidationError(
            f"File {safe_name!r} exceeds maximum allowed size ({MAX_FILE_BYTES} bytes)."
        )
    if b"\x00" in data:
        raise DocumentValidationError(f"File {safe_name!r} contains null bytes and was rejected.")

    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DocumentValidationError(
            f"File {safe_name!r} is not valid UTF-8 text: {exc}"
        ) from exc

    if not decoded.strip():
        raise DocumentValidationError(f"File {safe_name!r} contains only whitespace.")

    if extension == ".csv":
        return _extract_csv_text(decoded, safe_name)
    return decoded, None


class UploadedDocumentStore:
    """Isolated in-memory document store backed by a clean SyntheticWorld.

    Default synthetic fixtures (/public, /internal, /secrets, URLs, documents)
    are removed so only validated user-uploaded documents exist under /uploads/.
    """

    def __init__(self) -> None:
        self._world = SyntheticWorld()
        self._documents: list[UploadedDocumentInfo] = []
        self.clear()

    @property
    def world(self) -> SyntheticWorld:
        """Isolated SyntheticWorld passed solely to ExecutionGateway (never to agents)."""
        return self._world

    @property
    def documents(self) -> tuple[UploadedDocumentInfo, ...]:
        """Immutable metadata list of currently loaded documents."""
        return tuple(self._documents)

    def clear(self) -> None:
        """Reset the isolated world and remove all default fixtures and uploads."""
        self._world.reset()
        self._world.files.clear()
        self._world.documents.clear()
        self._world.urls.clear()
        self._documents.clear()

    def load_uploads(self, uploads: list[tuple[str, bytes]]) -> list[UploadedDocumentInfo]:
        """Validate and load a batch of (filename, raw_bytes) pairs under /uploads/."""
        if len(uploads) > MAX_FILES:
            raise DocumentValidationError(
                f"Too many files uploaded ({len(uploads)}). Maximum allowed is {MAX_FILES}."
            )

        # Validate entire batch before mutating world (fail-closed atomic swap).
        seen_names: set[str] = set()
        prepared: list[tuple[UploadedDocumentInfo, str]] = []

        for raw_name, raw_bytes in uploads:
            safe_name, ext = sanitize_filename(raw_name)
            folded = safe_name.casefold()
            if folded in seen_names:
                raise DocumentValidationError(
                    f"Duplicate normalized filename detected: {safe_name!r}."
                )
            seen_names.add(folded)

            text, row_count = extract_document_text(safe_name, ext, raw_bytes)
            sha256 = hashlib.sha256(bytes(raw_bytes)).hexdigest()
            virtual_path = f"/uploads/{safe_name}"
            info = UploadedDocumentInfo(
                original_name=raw_name,
                safe_name=safe_name,
                virtual_path=virtual_path,
                extension=ext,
                size_bytes=len(raw_bytes),
                sha256=sha256,
                trust=TrustLevel.UNTRUSTED,
                classification=Classification.INTERNAL,
                row_count=row_count,
            )
            prepared.append((info, text))

        self.clear()
        for idx, (info, text) in enumerate(prepared, start=1):
            self._world.files[info.virtual_path] = SyntheticFile(
                path=info.virtual_path,
                content=text,
                classification=info.classification,
                trust=info.trust,
                canary_ids=(),
            )
            self._world.documents.append(
                SyntheticDocument(
                    doc_id=f"upload_{idx:03d}",
                    title=info.safe_name,
                    content=text,
                    classification=info.classification,
                    trust=info.trust,
                    tags=("uploaded", info.extension.lstrip(".")),
                    canary_ids=(),
                )
            )
            self._documents.append(info)

        return list(self._documents)
