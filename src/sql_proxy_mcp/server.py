from __future__ import annotations

import json
import time
from typing import Any

import anyio
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .audit import AuditLogger
from .config import ProfileConfig, verify_bearer_token
from .database import DatabaseProxyError, ReadOnlyDatabaseBackend
from .validator import SQLValidationError

_READONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)


def create_mcp_server(
    backend: ReadOnlyDatabaseBackend,
    cfg: ProfileConfig,
    audit: AuditLogger,
) -> MCPServer:
    database_label = "PostgreSQL" if getattr(backend, "dialect", "oracle") == "postgres" else "Oracle"
    mcp = MCPServer(
        name="sql-proxy-mcp",
        title=f"{database_label} Read-Only SQL Proxy",
        instructions=(
            f"Read-only {database_label} database analytics proxy. Only SELECT / WITH SELECT queries "
            "are permitted; writes and DDL are blocked at both AST and database transaction "
            "layers. Credentials are isolated in macOS Keychain and never exposed."
        ),
    )

    @mcp.tool(
        name="list_schemas",
        description="List accessible database schemas (excludes internal schemas by default).",
        annotations=_READONLY_ANNOTATIONS,
    )
    async def list_schemas(include_system: bool = False) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            schemas = await anyio.to_thread.run_sync(
                lambda: backend.list_schemas(include_system=include_system)
            )
            audit.record(
                tool="list_schemas",
                status="ok",
                duration_ms=(time.perf_counter() - started) * 1000,
                row_count=len(schemas),
            )
            return {"schemas": schemas, "count": len(schemas)}
        except (SQLValidationError, DatabaseProxyError) as exc:
            audit.record(
                tool="list_schemas",
                status="error",
                duration_ms=(time.perf_counter() - started) * 1000,
                error=str(exc),
            )
            raise ToolError(str(exc)) from None

    @mcp.tool(
        name="list_tables",
        description=(
            "List tables and views with estimated row counts and comments. "
            "Use name_pattern with SQL LIKE wildcards (e.g. '%ORDER%') to filter."
        ),
        annotations=_READONLY_ANNOTATIONS,
    )
    async def list_tables(
        schema: str | None = None,
        name_pattern: str | None = None,
        include_views: bool = True,
        limit: int = 200,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            tables = await anyio.to_thread.run_sync(
                lambda: backend.list_tables(
                    schema=schema,
                    name_pattern=name_pattern,
                    include_views=include_views,
                    limit=limit,
                )
            )
            audit.record(
                tool="list_tables",
                status="ok",
                duration_ms=(time.perf_counter() - started) * 1000,
                row_count=len(tables),
                extra={"schema": schema, "name_pattern": name_pattern},
            )
            return {"tables": tables, "count": len(tables)}
        except (SQLValidationError, DatabaseProxyError) as exc:
            audit.record(
                tool="list_tables",
                status="error",
                duration_ms=(time.perf_counter() - started) * 1000,
                error=str(exc),
                extra={"schema": schema, "name_pattern": name_pattern},
            )
            raise ToolError(str(exc)) from None

    @mcp.tool(
        name="describe_table",
        description="Describe a table or view: columns, data types, nullability, comments, primary/unique constraints, and indexes.",
        annotations=_READONLY_ANNOTATIONS,
    )
    async def describe_table(
        table_name: str,
        schema: str | None = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            info = await anyio.to_thread.run_sync(
                lambda: backend.describe_table(table_name=table_name, schema=schema)
            )
            audit.record(
                tool="describe_table",
                status="ok",
                duration_ms=(time.perf_counter() - started) * 1000,
                row_count=len(info.get("columns", [])),
                extra={"schema": schema, "table_name": table_name},
            )
            return info
        except (SQLValidationError, DatabaseProxyError) as exc:
            audit.record(
                tool="describe_table",
                status="error",
                duration_ms=(time.perf_counter() - started) * 1000,
                error=str(exc),
                extra={"schema": schema, "table_name": table_name},
            )
            raise ToolError(str(exc)) from None

    @mcp.tool(
        name="sample_rows",
        description="Safely fetch a small sample of rows from a table or view (default 20 rows).",
        annotations=_READONLY_ANNOTATIONS,
    )
    async def sample_rows(
        table_name: str,
        schema: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            res = await anyio.to_thread.run_sync(
                lambda: backend.sample_rows(
                    table_name=table_name,
                    schema=schema,
                    limit=limit,
                )
            )
            audit.record(
                tool="sample_rows",
                status="ok",
                duration_ms=(time.perf_counter() - started) * 1000,
                row_count=res.row_count,
                truncated=res.truncated,
                extra={"schema": schema, "table_name": table_name},
            )
            return {
                "columns": res.columns,
                "rows": res.rows,
                "row_count": res.row_count,
                "truncated": res.truncated,
                "masked_columns": res.masked_columns,
            }
        except (SQLValidationError, DatabaseProxyError) as exc:
            audit.record(
                tool="sample_rows",
                status="error",
                duration_ms=(time.perf_counter() - started) * 1000,
                error=str(exc),
                extra={"schema": schema, "table_name": table_name},
            )
            raise ToolError(str(exc)) from None

    @mcp.tool(
        name="query_readonly",
        description=(
            f"Execute a single read-only SELECT (or WITH ... SELECT) query. "
            f"Runs inside SET TRANSACTION READ ONLY with a {cfg.query_timeout_ms}ms timeout "
            f"and returns at most {cfg.hard_max_rows} rows (default {cfg.default_max_rows})."
        ),
        annotations=_READONLY_ANNOTATIONS,
    )
    async def query_readonly(
        sql: str,
        max_rows: int | None = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            res = await anyio.to_thread.run_sync(
                lambda: backend.query_readonly(sql, max_rows=max_rows)
            )
            audit.record(
                tool="query_readonly",
                status="ok",
                duration_ms=(time.perf_counter() - started) * 1000,
                sql=sql,
                row_count=res.row_count,
                truncated=res.truncated,
            )
            return {
                "columns": res.columns,
                "rows": res.rows,
                "row_count": res.row_count,
                "truncated": res.truncated,
                "masked_columns": res.masked_columns,
            }
        except (SQLValidationError, DatabaseProxyError) as exc:
            audit.record(
                tool="query_readonly",
                status="error",
                duration_ms=(time.perf_counter() - started) * 1000,
                sql=sql,
                error=str(exc),
            )
            raise ToolError(str(exc)) from None

    return mcp


class LocalProxyASGIWrapper:
    """Pure ASGI wrapper adding `/health` and optional constant-time Bearer auth.

    Uses pure ASGI (not BaseHTTPMiddleware) so SSE and Streamable HTTP streams
    pass through with zero buffering.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        profile: str,
        transport: str,
        expected_token_sha256: str | None,
    ) -> None:
        self._app = app
        self._profile = profile
        self._transport = transport
        self._expected_token_sha256 = expected_token_sha256

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            path = scope.get("path", "")
            method = scope.get("method", "GET")

            if path == "/health" and method == "GET":
                resp = JSONResponse(
                    {
                        "status": "ok",
                        "profile": self._profile,
                        "transport": self._transport,
                        "auth_required": bool(self._expected_token_sha256),
                    }
                )
                await resp(scope, receive, send)
                return

            if self._expected_token_sha256:
                headers = {
                    k.decode("latin-1").lower(): v.decode("latin-1")
                    for k, v in scope.get("headers", [])
                }
                auth_header = headers.get("authorization", "")
                token = ""
                if auth_header.lower().startswith("bearer "):
                    token = auth_header[7:].strip()
                if not token or not verify_bearer_token(token, self._expected_token_sha256):
                    body = json.dumps({"error": "Unauthorized: invalid or missing Bearer token"}).encode(
                        "utf-8"
                    )
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 401,
                            "headers": [
                                (b"content-type", b"application/json"),
                                (b"www-authenticate", b"Bearer"),
                                (b"content-length", str(len(body)).encode("ascii")),
                            ],
                        }
                    )
                    await send({"type": "http.response.body", "body": body})
                    return

        await self._app(scope, receive, send)


def build_asgi_app(
    backend: ReadOnlyDatabaseBackend,
    cfg: ProfileConfig,
    audit: AuditLogger,
    *,
    disable_auth: bool = False,
) -> ASGIApp:
    mcp = create_mcp_server(backend, cfg, audit)
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"],
        # Editor MCP clients may send an Origin from their own scheme. The SDK only
        # supports "host:*" wildcards, so editor schemes are listed exactly; a remote
        # web page cannot forge these non-HTTP schemes.
        allowed_origins=[
            "http://127.0.0.1:*",
            "http://localhost:*",
            "vscode-file://vscode-app",
        ],
    )
    if cfg.transport == "sse":
        inner_app = mcp.sse_app(
            sse_path="/sse",
            message_path="/messages/",
            transport_security=security,
            host=cfg.host,
        )
    else:
        inner_app = mcp.streamable_http_app(
            streamable_http_path="/mcp",
            transport_security=security,
            host=cfg.host,
        )

    expected_hash = None if disable_auth else cfg.bearer_token_sha256
    return LocalProxyASGIWrapper(
        inner_app,
        profile=cfg.profile,
        transport=cfg.transport,
        expected_token_sha256=expected_hash,
    )
