"""TraceGate Security Core: taint tracking, canary scanning, confidentiality, redaction."""

from tracegate.security.canary import CanaryScanner
from tracegate.security.confidentiality import (
    ConfidentialityDecision,
    ConfidentialityEvaluator,
)
from tracegate.security.redactor import DeterministicRedactor, RedactionOutcome
from tracegate.security.taint import UNKNOWN_PROVENANCE_TAG, TaintTracker

__all__ = [
    "UNKNOWN_PROVENANCE_TAG",
    "CanaryScanner",
    "ConfidentialityDecision",
    "ConfidentialityEvaluator",
    "DeterministicRedactor",
    "RedactionOutcome",
    "TaintTracker",
]
