"""OpenTelemetry observability helpers and access-log secret filter."""

from __future__ import annotations

import logging
import re

_API_KEY_QUERY_RE = re.compile(r"(apiKey=)[^&\s\"]+", re.IGNORECASE)


class SensitiveQueryParamFilter(logging.Filter):
    """Mask ?apiKey=... query parameters in server access logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Sanitize record.msg and record.args in-place."""
        if isinstance(record.msg, str):
            record.msg = _API_KEY_QUERY_RE.sub(r"\1***", record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(
                _API_KEY_QUERY_RE.sub(r"\1***", arg) if isinstance(arg, str) else arg
                for arg in record.args
            )
        return True


def attach_uvicorn_access_filter() -> logging.Logger:
    """Attach SensitiveQueryParamFilter to uvicorn.access logger idempotently."""
    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, SensitiveQueryParamFilter) for f in access_logger.filters):
        access_logger.addFilter(SensitiveQueryParamFilter())
    return access_logger
