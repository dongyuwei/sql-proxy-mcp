import json
import socket
import threading
import time
from typing import Any
from unittest.mock import patch

import httpx
import pytest
import uvicorn

from sql_proxy_mcp.audit import AuditLogger
from sql_proxy_mcp.config import (
    ProfileConfig,
    generate_bearer_token,
    hash_bearer_token,
)
from sql_proxy_mcp.keychain import OracleCredentials
from sql_proxy_mcp.oracle_pool import OracleProxyError, OracleReadOnlyPool, QueryResult
from sql_proxy_mcp.server import build_asgi_app
from sql_proxy_mcp.validator import validate_readonly_sql


class FakeOracleBackend:
    def __init__(self, allowed_schemas: list[str] | None = None) -> None:
        self.allowed_schemas = allowed_schemas or []

    def ping(self) -> bool:
        return True

    def list_schemas(self, *, include_system: bool = False) -> list[str]:
        return ["APP", "ANALYTICS"]

    def list_tables(
        self,
        *,
        schema: str | None = None,
        name_pattern: str | None = None,
        include_views: bool = True,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        return [
            {
                "schema": schema or "APP",
                "table_name": "ORDERS",
                "object_type": "TABLE",
                "num_rows_estimate": 1200,
                "comments": "Customer orders",
            }
        ]

    def describe_table(self, *, table_name: str, schema: str | None = None) -> dict[str, Any]:
        return {
            "table_name": table_name.upper(),
            "schema": schema or "APP",
            "columns": [
                {
                    "schema": schema or "APP",
                    "column_id": 1,
                    "column_name": "ORDER_ID",
                    "data_type": "NUMBER",
                    "data_length": 22,
                    "data_precision": 10,
                    "data_scale": 0,
                    "nullable": False,
                    "comments": "PK",
                }
            ],
            "constraints": [],
            "indexes": [],
        }

    def sample_rows(
        self,
        *,
        table_name: str,
        schema: str | None = None,
        limit: int = 20,
    ) -> QueryResult:
        return QueryResult(
            columns=["ORDER_ID", "USER_PASSWORD"],
            rows=[{"ORDER_ID": 101, "USER_PASSWORD": "***REDACTED***"}],
            row_count=1,
            truncated=False,
            masked_columns=["USER_PASSWORD"],
        )

    def query_readonly(self, sql: str, *, max_rows: int | None = None) -> QueryResult:
        validate_readonly_sql(sql, allowed_schemas=self.allowed_schemas)
        if "TRIGGER_ERROR" in sql.upper():
            raise OracleProxyError("ORA-00942: table or view does not exist")
        return QueryResult(
            columns=["CNT"],
            rows=[{"CNT": 42}],
            row_count=1,
            truncated=False,
            masked_columns=[],
        )

    def close(self) -> None:
        pass


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _parse_mcp_response(resp: httpx.Response) -> dict[str, Any]:
    ct = resp.headers.get("content-type", "")
    if "application/json" in ct:
        return resp.json()
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    raise AssertionError(f"Unexpected MCP response ({ct}): {resp.text}")


@pytest.fixture()
def live_mcp_server(tmp_path):
    port = _free_port()
    token = generate_bearer_token()
    audit_path = tmp_path / "audit.jsonl"
    cfg = ProfileConfig(
        profile="testprof",
        host="127.0.0.1",
        port=port,
        transport="streamable-http",
        bearer_token_sha256=hash_bearer_token(token),
        audit_log_path=str(audit_path),
    )
    audit = AuditLogger(audit_path, profile="testprof")
    app = build_asgi_app(FakeOracleBackend(), cfg, audit)
    uv_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(uv_config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            r = httpx.get(f"{base_url}/health", timeout=0.5)
            if r.status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    else:
        raise RuntimeError("Test uvicorn server did not start in time")

    yield base_url, token, audit_path

    server.should_exit = True
    thread.join(timeout=5)


def test_http_mcp_auth_and_tools_end_to_end(live_mcp_server):
    base_url, token, audit_path = live_mcp_server
    mcp_url = f"{base_url}/mcp"
    accept = "application/json, text/event-stream"

    # 1. /health requires no auth and leaks no secrets
    health = httpx.get(f"{base_url}/health")
    assert health.status_code == 200
    assert health.json()["auth_required"] is True

    # 2. Missing or wrong Bearer token returns 401
    init_body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1.0"},
        },
    }
    unauth = httpx.post(mcp_url, json=init_body, headers={"Accept": accept})
    assert unauth.status_code == 401

    wrong = httpx.post(
        mcp_url,
        json=init_body,
        headers={"Accept": accept, "Authorization": "Bearer wrong-token"},
    )
    assert wrong.status_code == 401

    # 3. DNS rebinding Host header is rejected
    rebind = httpx.post(
        mcp_url,
        json=init_body,
        headers={
            "Accept": accept,
            "Authorization": f"Bearer {token}",
            "Host": "evil.example.com",
        },
    )
    assert rebind.status_code == 421

    # 3b. Editor-scheme Origin is allowed (Cursor sends it from its utility process)
    for origin in ("vscode-file://vscode-app", "http://127.0.0.1:1234"):
        ok = httpx.post(
            mcp_url,
            json=init_body,
            headers={
                "Accept": accept,
                "Authorization": f"Bearer {token}",
                "Origin": origin,
            },
        )
        assert ok.status_code == 200, origin

    # 3c. A remote web origin is still rejected
    cross = httpx.post(
        mcp_url,
        json=init_body,
        headers={
            "Accept": accept,
            "Authorization": f"Bearer {token}",
            "Origin": "https://evil.example.com",
        },
    )
    assert cross.status_code == 403

    # 4. Authorized MCP initialize + tools/list + tools/call
    auth_headers = {"Accept": accept, "Authorization": f"Bearer {token}"}
    init_resp = httpx.post(mcp_url, json=init_body, headers=auth_headers)
    assert init_resp.status_code == 200
    session_id = init_resp.headers.get("mcp-session-id")
    if session_id:
        auth_headers["mcp-session-id"] = session_id

    httpx.post(
        mcp_url,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        headers=auth_headers,
    )

    tools_resp = httpx.post(
        mcp_url,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        headers=auth_headers,
    )
    assert tools_resp.status_code == 200
    tool_names = {t["name"] for t in _parse_mcp_response(tools_resp)["result"]["tools"]}
    assert tool_names == {
        "list_schemas",
        "list_tables",
        "describe_table",
        "sample_rows",
        "query_readonly",
    }

    # Valid SELECT query
    ok_call = httpx.post(
        mcp_url,
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "query_readonly", "arguments": {"sql": "SELECT COUNT(*) AS cnt FROM orders"}},
        },
        headers=auth_headers,
    )
    assert ok_call.status_code == 200
    ok_payload = _parse_mcp_response(ok_call)["result"]
    assert ok_payload.get("isError") is not True
    assert "42" in json.dumps(ok_payload)

    # Blocked write query
    bad_call = httpx.post(
        mcp_url,
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "query_readonly", "arguments": {"sql": "DELETE FROM orders"}},
        },
        headers=auth_headers,
    )
    assert bad_call.status_code == 200
    bad_payload = _parse_mcp_response(bad_call)["result"]
    assert bad_payload.get("isError") is True
    assert "Only read-only SELECT queries are allowed" in json.dumps(bad_payload)

    # Audit log recorded both calls
    entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == 2
    assert entries[0]["status"] == "ok"
    assert entries[0]["row_count"] == 1
    assert entries[1]["status"] == "error"


def test_oracle_pool_enforces_readonly_tx_and_rollback():
    executed_sql: list[str] = []
    rolled_back = {"count": 0}

    class FakeCursor:
        def __init__(self):
            self.arraysize = 100
            self.description = [("ID",), ("SECRET_TOKEN",)]

        def execute(self, sql, binds=None):
            executed_sql.append(sql)

        def fetchmany(self, n):
            return [(1, "tok-1"), (2, "tok-2"), (3, "tok-3")][:n]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    class FakeConn:
        call_timeout = 0

        def cursor(self):
            return FakeCursor()

        def rollback(self):
            rolled_back["count"] += 1

    class FakePool:
        def acquire(self):
            return FakeConn()

        def release(self, conn):
            pass

        def close(self, force=False):
            pass

    creds = OracleCredentials(
        profile="mock",
        jdbc_url="jdbc:oracle:thin:@//secret.host.local:1521/PROD",
        username="ro_user",
        password="UltraSecretPassword!",
    )
    cfg = ProfileConfig(profile="mock", default_max_rows=2, hard_max_rows=10)

    with patch("sql_proxy_mcp.oracle_pool.oracledb.create_pool", return_value=FakePool()):
        pool = OracleReadOnlyPool(creds, cfg)
        res = pool.query_readonly("SELECT id, secret_token FROM demo;", max_rows=2)

    assert executed_sql[0] == "SET TRANSACTION READ ONLY"
    assert executed_sql[1] == "SELECT id, secret_token FROM demo"
    assert rolled_back["count"] == 1
    assert res.row_count == 2
    assert res.truncated is True
    assert res.masked_columns == ["SECRET_TOKEN"]
    assert res.rows[0]["SECRET_TOKEN"] == "***REDACTED***"


def test_oracle_pool_retries_once_on_dead_connection():
    """A pooled session that died while idle (e.g. DPY-1001 after a VPN drop) is
    discarded and the acquire is retried on a fresh connection."""
    dropped = {"count": 0}
    acquires = {"count": 0}

    class FakeCursor:
        def __init__(self, conn):
            self.description = [("ID",)]
            self.arraysize = 100
            self._conn = conn

        def execute(self, sql, binds=None):
            if self._conn.dead:
                raise RuntimeError("DPY-1001: not connected to database")

        def fetchmany(self, n):
            return [(7,)]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    class FakeConn:
        def __init__(self, dead):
            self.dead = dead
            self.call_timeout = 0

        def cursor(self):
            return FakeCursor(self)

        def rollback(self):
            pass

    class FakePool:
        def acquire(self):
            acquires["count"] += 1
            return FakeConn(dead=acquires["count"] == 1)

        def drop(self, conn):
            dropped["count"] += 1

        def release(self, conn):
            pass

        def close(self, force=False):
            pass

    creds = OracleCredentials(
        profile="mock",
        jdbc_url="jdbc:oracle:thin:@//secret.host.local:1521/PROD",
        username="ro_user",
        password="UltraSecretPassword!",
    )
    cfg = ProfileConfig(profile="mock", default_max_rows=5, hard_max_rows=10)

    with patch("sql_proxy_mcp.oracle_pool.oracledb.create_pool", return_value=FakePool()):
        pool = OracleReadOnlyPool(creds, cfg)
        res = pool.query_readonly("SELECT id FROM demo;", max_rows=5)

    assert acquires["count"] == 2
    assert dropped["count"] == 1
    assert res.row_count == 1
