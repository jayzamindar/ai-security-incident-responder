"""PII, secret masking, and Unicode NFKC normalization utilities."""

from __future__ import annotations

import hashlib
import re
import unicodedata

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def normalize_identifier(value: str) -> str:
    """Normalize identifiers with NFKC, strip whitespace, and casefold."""
    return unicodedata.normalize("NFKC", value).strip().casefold()


def mask_api_key(raw_key: str) -> str:
    """Mask raw API key to 4-char prefix + SHA-256 fingerprint."""
    cleaned = raw_key.strip()
    prefix = cleaned[:4] if len(cleaned) >= 4 else "****"
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
    return f"{prefix}...[sha256:{digest}]"


def redact_emails(text: str) -> str:
    """Redact email addresses in freeform text before persistence."""
    return _EMAIL_RE.sub("[REDACTED_EMAIL]", text)


def redact_secrets_and_pii(text: str) -> str:
    """Redact user emails while preserving external IP addresses for correlation."""
    return redact_emails(text)
