from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class QueryResult:
    columns: list[str]
    rows: list[dict[str, Any]]
    row_count: int
    truncated: bool
    masked_columns: list[str]


class ReadOnlyDatabaseBackend(Protocol):
    def ping(self) -> bool: ...
    def list_schemas(self, *, include_system: bool = False) -> list[str]: ...
    def list_tables(
        self,
        *,
        schema: str | None = None,
        name_pattern: str | None = None,
        include_views: bool = True,
        limit: int = 200,
    ) -> list[dict[str, Any]]: ...
    def describe_table(
        self,
        *,
        table_name: str,
        schema: str | None = None,
    ) -> dict[str, Any]: ...
    def sample_rows(
        self,
        *,
        table_name: str,
        schema: str | None = None,
        limit: int = 20,
    ) -> QueryResult: ...
    def query_readonly(
        self,
        sql: str,
        *,
        max_rows: int | None = None,
    ) -> QueryResult: ...
    def close(self) -> None: ...


class DatabaseProxyError(RuntimeError):
    """Sanitized database execution error safe to return to the model."""
