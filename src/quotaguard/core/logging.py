"""Structured JSON logging configuration with secret masking and context propagation."""

import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

# Sensitive field patterns to redact from logs
SENSITIVE_PATTERNS = [
    re.compile(r"qg_[a-z0-9]+_[a-z0-9]+_[A-Za-z0-9_\-]+", re.IGNORECASE),
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"password[\"']?\s*[:=]\s*[\"']?([^\"',&\s]+)", re.IGNORECASE),
]


def mask_sensitive_data(text: str) -> str:
    """Mask any leaked credentials, API keys, or bearer tokens in log output."""
    for pattern in SENSITIVE_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


class JsonFormatter(logging.Formatter):
    """Formats log records as JSON lines for ingestion by log collectors."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": mask_sensitive_data(record.getMessage()),
        }

        if hasattr(record, "request_id"):
            log_entry["request_id"] = record.request_id

        if hasattr(record, "organization_id"):
            log_entry["organization_id"] = record.organization_id

        if hasattr(record, "key_id"):
            log_entry["key_id"] = record.key_id

        if record.exc_info:
            log_entry["exception"] = mask_sensitive_data(self.formatException(record.exc_info))

        return json.dumps(log_entry)


def setup_logging(level: str = "INFO") -> None:
    """Initialize structured logging for application and third-party libraries."""
    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    # Avoid duplicate handlers if setup is called multiple times
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        root_logger.addHandler(handler)

    # Suppress verbose third-party logs
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("asyncio").setLevel(logging.WARNING)
