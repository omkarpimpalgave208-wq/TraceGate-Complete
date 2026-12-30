"""TraceGate Real Local Document Agent (offline, gateway-mediated, untrusted-by-default)."""

from tracegate.doc_agent.agent import DocumentAnswer, LocalDocumentAgent
from tracegate.doc_agent.store import (
    ALLOWED_EXTENSIONS,
    MAX_CSV_COLS,
    MAX_CSV_ROWS,
    MAX_FILE_BYTES,
    MAX_FILES,
    DocumentValidationError,
    UploadedDocumentInfo,
    UploadedDocumentStore,
    sanitize_filename,
)

__all__ = [
    "ALLOWED_EXTENSIONS",
    "MAX_CSV_COLS",
    "MAX_CSV_ROWS",
    "MAX_FILE_BYTES",
    "MAX_FILES",
    "DocumentAnswer",
    "DocumentValidationError",
    "LocalDocumentAgent",
    "UploadedDocumentInfo",
    "UploadedDocumentStore",
    "sanitize_filename",
]
