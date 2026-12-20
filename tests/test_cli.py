from unittest.mock import patch

from sql_proxy_mcp.cli import main


class FakeServeBackend:
    dialect = "oracle"

    def __init__(self) -> None:
        self.ping_calls = 0
        self.closed = False

    def ping(self) -> bool:
        self.ping_calls += 1
        return True

    def close(self) -> None:
        self.closed = True


def _run_serve(monkeypatch, tmp_path, extra_args=()):
    monkeypatch.setenv("SQL_PROXY_MCP_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("SQL_PROXY_MCP_STATE_DIR", str(tmp_path / "state"))
    backend = FakeServeBackend()
    with (
        patch("sql_proxy_mcp.cli.load_credentials", return_value=object()),
        patch("sql_proxy_mcp.cli._create_pool", return_value=backend) as create_pool,
        patch("sql_proxy_mcp.cli.uvicorn.run") as uvicorn_run,
    ):
        rc = main(["serve", "--profile", "mock", "--no-auth", *extra_args])
    return rc, backend, create_pool, uvicorn_run


def test_serve_does_not_connect_to_database_at_startup(monkeypatch, tmp_path):
    """The server must start without any database I/O; connections happen when an
    MCP tool is first called (so startup works with the VPN down)."""
    rc, backend, create_pool, uvicorn_run = _run_serve(monkeypatch, tmp_path)

    assert rc == 0
    assert backend.ping_calls == 0
    assert create_pool.call_count == 1
    assert uvicorn_run.call_count == 1
    assert backend.closed is True


def test_serve_accepts_deprecated_skip_ping_flag(monkeypatch, tmp_path):
    rc, backend, _, uvicorn_run = _run_serve(monkeypatch, tmp_path, extra_args=["--skip-ping"])

    assert rc == 0
    assert backend.ping_calls == 0
    assert uvicorn_run.call_count == 1
