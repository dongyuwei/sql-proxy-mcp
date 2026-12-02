from __future__ import annotations

import base64
import datetime as dt
import decimal
import re
from collections.abc import Iterable, Sequence
from typing import Any

_IP_PORT_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")
_TNS_SECRET_RE = re.compile(
    r"(\(\s*(?:HOST|PORT|SERVICE_NAME|SID)\s*=\s*)([^)\s]+)(\s*\))",
    re.IGNORECASE,
)
_JDBC_URL_RE = re.compile(r"jdbc:(oracle|postgresql):[^\s\"']+", re.IGNORECASE)
_POSTGRES_URL_RE = re.compile(r"postgres(?:ql)?://[^\s\"']+", re.IGNORECASE)


def sanitize_error(
    err: BaseException | str,
    sensitive_tokens: Sequence[str] = (),
    *,
    always_redact: Sequence[str] = (),
) -> str:
    """Scrub connection details and credentials from exception messages."""
    text = str(err)
    for secret in always_redact:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    for token in sensitive_tokens:
        if not token or len(token) < 2:
            continue
        if len(token) <= 3 and token.isalnum():
            text = re.sub(rf"\b{re.escape(token)}\b", "[REDACTED]", text)
        else:
            text = text.replace(token, "[REDACTED]")
    text = _JDBC_URL_RE.sub(lambda m: f"jdbc:{m.group(1)}:[REDACTED]", text)
    text = _POSTGRES_URL_RE.sub("postgresql://[REDACTED]", text)
    text = _TNS_SECRET_RE.sub(r"\1[REDACTED]\3", text)
    text = _IP_PORT_RE.sub("[REDACTED_ADDR]", text)
    return text


def should_mask_column(column_name: str, mask_patterns: Iterable[str]) -> bool:
    lowered = column_name.lower()
    for pat in mask_patterns:
        if not pat:
            continue
        if pat.lower() in lowered:
            return True
    return False


def serialize_cell(
    value: Any,
    *,
    max_cell_chars: int = 2000,
    masked: bool = False,
) -> Any:
    if masked:
        return None if value is None else "***REDACTED***"
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, decimal.Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, (dt.datetime, dt.date)):
        return value.isoformat()
    if isinstance(value, dt.timedelta):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) <= 32:
            return f"<BINARY {len(raw)}B b64:{base64.b64encode(raw).decode('ascii')}>"
        return f"<BINARY {len(raw)} bytes>"

    # Handle Oracle LOB objects (duck-typed so unit tests don't need live Oracle LOBs)
    read_fn = getattr(value, "read", None)
    if callable(read_fn):
        try:
            lob_data = read_fn(1, max_cell_chars + 1)
        except TypeError:
            lob_data = read_fn()
        return serialize_cell(lob_data, max_cell_chars=max_cell_chars, masked=False)

    text = str(value)
    if len(text) > max_cell_chars:
        return text[:max_cell_chars] + f"... [truncated {len(text) - max_cell_chars} chars]"
    return text
