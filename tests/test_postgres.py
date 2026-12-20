from unittest.mock import patch

import pytest

from sql_proxy_mcp.config import ProfileConfig
from sql_proxy_mcp.keychain import DatabaseCredentials
from sql_proxy_mcp.postgres_pool import PostgresReadOnlyPool
from sql_proxy_mcp.validator import SQLValidationError


class FakeCursor:
    def __init__(self):
        self.arraysize = 100
        self.description = None
        self.executed = []

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        if sql == "SELECT id, secret_token FROM demo":
            self.description = [("id",), ("secret_token",)]

    def fetchone(self):
        return (1,)

    def fetchmany(self, size):
        return [(1, "tok-1"), (2, "tok-2"), (3, "tok-3")][:size]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class FakeConnection:
    def __init__(self):
        self.fake_cursor = FakeCursor()
        self.rollback_count = 0

    def cursor(self):
        return self.fake_cursor

    def rollback(self):
        self.rollback_count += 1


class FakePool:
    def __init__(self):
        self.conn = FakeConnection()
        self.put_count = 0
        self.open_count = 0

    def open(self, **kwargs):
        self.open_count += 1

    def wait(self, timeout):
        pass

    def getconn(self, timeout):
        return self.conn

    def putconn(self, conn):
        self.put_count += 1

    def close(self):
        pass


def test_postgres_pool_enforces_readonly_timeout_and_rollback():
    fake_pool = FakePool()
    creds = DatabaseCredentials(
        profile="mock",
        jdbc_url="jdbc:postgresql://secret.host.local:5432/appdb",
        username="ro_user",
        password="UltraSecretPassword!",
    )
    cfg = ProfileConfig(
        profile="mock",
        database="postgres",
        default_schema="app",
        allowed_schemas=["app"],
        default_max_rows=2,
        hard_max_rows=10,
    )

    with patch("sql_proxy_mcp.postgres_pool.ConnectionPool", return_value=fake_pool) as pool_cls:
        pool = PostgresReadOnlyPool(creds, cfg)
        result = pool.query_readonly("SELECT id, secret_token FROM demo;", max_rows=2)

    connect_kwargs = pool_cls.call_args.kwargs
    assert connect_kwargs["conninfo"] == "postgresql://secret.host.local:5432/appdb"
    assert connect_kwargs["kwargs"]["options"].startswith("-c default_transaction_read_only=on")
    assert "UltraSecretPassword!" not in connect_kwargs["conninfo"]

    executed = fake_pool.conn.fake_cursor.executed
    assert executed[0] == ("SET TRANSACTION READ ONLY", None)
    assert executed[1] == ("SELECT set_config('statement_timeout', %s, true)", ("15000",))
    assert executed[2][0] == "SELECT set_config('search_path', %s, true)"
    assert executed[3] == ("SELECT id, secret_token FROM demo", None)
    assert fake_pool.conn.rollback_count == 2
    assert fake_pool.put_count == 1
    assert result.row_count == 2
    assert result.truncated is True
    assert result.masked_columns == ["secret_token"]
    assert result.rows[0]["secret_token"] == "***REDACTED***"


def test_postgres_pool_does_not_connect_at_init():
    """The server must start without touching the database; connections are
    opened lazily on the first tool call (e.g. the server can start with VPN down)."""
    fake_pool = FakePool()
    creds = DatabaseCredentials(
        profile="mock",
        jdbc_url="jdbc:postgresql://secret.host.local:5432/appdb",
        username="ro_user",
        password="UltraSecretPassword!",
    )
    cfg = ProfileConfig(database="postgres")

    with patch("sql_proxy_mcp.postgres_pool.ConnectionPool", return_value=fake_pool) as pool_cls:
        pool = PostgresReadOnlyPool(creds, cfg)
        assert pool_cls.call_args.kwargs["open"] is False
        assert fake_pool.open_count == 0

        pool.ping()
        assert fake_pool.open_count == 1


def test_postgres_pool_blocks_writes_and_disallowed_schemas_before_execution():
    fake_pool = FakePool()
    creds = DatabaseCredentials("mock", "jdbc:postgresql:appdb", "ro", "secret")
    cfg = ProfileConfig(database="postgres", allowed_schemas=["app"])

    with patch("sql_proxy_mcp.postgres_pool.ConnectionPool", return_value=fake_pool):
        pool = PostgresReadOnlyPool(creds, cfg)
        with pytest.raises(SQLValidationError):
            pool.query_readonly("WITH changed AS (DELETE FROM app.demo RETURNING *) SELECT * FROM changed")
        with pytest.raises(SQLValidationError):
            pool.query_readonly("SELECT * FROM hr.payroll")

    assert fake_pool.conn.fake_cursor.executed == []
    assert fake_pool.put_count == 0


def test_postgres_sample_rows_uses_validated_quoted_identifiers():
    fake_pool = FakePool()
    creds = DatabaseCredentials("mock", "jdbc:postgresql:appdb", "ro", "secret")
    cfg = ProfileConfig(database="postgres", default_schema="app")

    with patch("sql_proxy_mcp.postgres_pool.ConnectionPool", return_value=fake_pool):
        pool = PostgresReadOnlyPool(creds, cfg)
        with pytest.raises(SQLValidationError):
            pool.sample_rows(table_name='demo"; DROP TABLE app.demo; --')

    assert fake_pool.conn.fake_cursor.executed == []
