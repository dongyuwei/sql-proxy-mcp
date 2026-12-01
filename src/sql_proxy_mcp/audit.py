from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from typing import Any


class AuditLogger:
    """Append-only JSONL audit logger for MCP SQL tool calls (never logs secrets)."""

    def __init__(self, log_path: str | Path, profile: str) -> None:
        self._path = Path(log_path).expanduser()
        self._profile = profile

    def record(
        self,
        *,
        tool: str,
        status: str,
        duration_ms: float,
        sql: str | None = None,
        row_count: int | None = None,
        truncated: bool | None = None,
        error: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
            "profile": self._profile,
            "tool": tool,
            "status": status,
            "duration_ms": round(duration_ms, 2),
        }
        if sql is not None:
            entry["sql"] = sql[:1000] + ("..." if len(sql) > 1000 else "")
        if row_count is not None:
            entry["row_count"] = row_count
        if truncated is not None:
            entry["truncated"] = truncated
        if error is not None:
            entry["error"] = error[:500]
        if extra:
            entry.update(extra)

        self._path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._path.parent, 0o700)
        except OSError:
            pass
        fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
