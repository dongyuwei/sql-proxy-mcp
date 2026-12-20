from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Sequence

import uvicorn

from .audit import AuditLogger
from .config import (
    ProfileConfig,
    generate_bearer_token,
    hash_bearer_token,
    load_profile_config,
    save_profile_config,
)
from .database import DatabaseProxyError
from .jdbc import detect_database, parse_oracle_jdbc, parse_postgres_jdbc
from .keychain import (
    KeychainError,
    delete_credentials,
    has_credentials,
    load_credentials,
    save_credentials,
    validate_profile_name,
)
from .oracle_pool import OracleReadOnlyPool
from .server import build_asgi_app


def _format_zcode_snippet(
    cfg: ProfileConfig,
    bearer_token: str | None = None,
) -> str:
    endpoint = "/sse" if cfg.transport == "sse" else "/mcp"
    mcp_type = "sse" if cfg.transport == "sse" else "http"
    server_name = (
        f"{cfg.database}-{cfg.profile}" if cfg.profile != "default" else f"{cfg.database}-readonly"
    )
    entry: dict[str, object] = {
        "type": mcp_type,
        "url": f"http://{cfg.host}:{cfg.port}{endpoint}",
    }
    if cfg.bearer_token_sha256:
        token_display = bearer_token or "<YOUR_BEARER_TOKEN>"
        entry["headers"] = {"Authorization": f"Bearer {token_display}"}
    return json.dumps({"mcp": {"servers": {server_name: entry}}}, indent=2)


def _create_pool(creds, cfg: ProfileConfig):
    if cfg.database == "postgres":
        from .postgres_pool import PostgresReadOnlyPool

        return PostgresReadOnlyPool(creds, cfg)
    return OracleReadOnlyPool(creds, cfg)


def _cmd_setup(args: argparse.Namespace) -> int:
    profile = validate_profile_name(args.profile)
    cfg = load_profile_config(profile)
    if args.port is not None:
        cfg.port = args.port
    if args.transport is not None:
        cfg.transport = args.transport
    if args.max_rows is not None:
        cfg.default_max_rows = args.max_rows
    if args.timeout_ms is not None:
        cfg.query_timeout_ms = args.timeout_ms

    print(f"Configuring read-only database MCP profile: {profile}")
    print("Credentials will be stored ONLY in macOS Keychain (with strict -T \"\" ACL).")
    print()

    jdbc_url = getpass.getpass("Oracle/PostgreSQL JDBC URL (hidden input): ").strip()
    if not jdbc_url:
        print("Error: JDBC URL cannot be empty.", file=sys.stderr)
        return 1

    try:
        database = detect_database(jdbc_url)
        parsed = parse_postgres_jdbc(jdbc_url) if database == "postgres" else parse_oracle_jdbc(jdbc_url)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    cfg.database = database
    normalize = str.upper if database == "oracle" else str.lower
    if args.default_schema is not None:
        cfg.default_schema = normalize(args.default_schema.strip()) or None
    if args.allowed_schemas is not None:
        cfg.allowed_schemas = [
            normalize(s.strip()) for s in args.allowed_schemas.split(",") if s.strip()
        ]
    database_label = "PostgreSQL" if database == "postgres" else "Oracle"

    username = input(f"{database_label} Username: ").strip()
    if not username and parsed.embedded_username:
        username = parsed.embedded_username
    if not username:
        print("Error: Username cannot be empty.", file=sys.stderr)
        return 1

    password = getpass.getpass(f"{database_label} Password (hidden input): ")
    if not password and parsed.embedded_password:
        password = parsed.embedded_password
    if not password:
        print("Error: Password cannot be empty.", file=sys.stderr)
        return 1

    try:
        save_credentials(profile, jdbc_url, username, password)
    except KeychainError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    issued_token: str | None = None
    if args.no_token:
        cfg.bearer_token_sha256 = None
    else:
        issued_token = generate_bearer_token()
        cfg.bearer_token_sha256 = hash_bearer_token(issued_token)

    cfg_path = save_profile_config(cfg)
    print()
    print(f"Saved {database_label} credentials to macOS Keychain (service='sql-proxy-mcp', account='{profile}').")
    print(f"Saved non-secret profile settings to {cfg_path}.")
    print()
    print("Next steps:")
    print(f"  1. Start the local server (triggers one macOS Keychain approval):")
    print(f"     uv run sql-proxy-mcp serve --profile {profile}")
    print()
    print("  2. Merge the following into ~/.zcode/cli/config.json (save the token now; it is not stored in plaintext):")
    print(_format_zcode_snippet(cfg, issued_token))
    return 0


def _cmd_test(args: argparse.Namespace) -> int:
    profile = validate_profile_name(args.profile)
    cfg = load_profile_config(profile)
    print(f"Loading credentials for profile {profile!r} from macOS Keychain...")
    try:
        creds = load_credentials(profile)
        pool = _create_pool(creds, cfg)
    except (KeychainError, DatabaseProxyError, ValueError) as exc:
        print(f"Connection failed: {exc}", file=sys.stderr)
        return 1

    try:
        ok = pool.ping()
        if ok:
            print(f"OK: Read-only {cfg.database} connection verified (profile={profile!r}).")
            return 0
        print("Connection check returned unexpected result.", file=sys.stderr)
        return 1
    except DatabaseProxyError as exc:
        print(f"Query failed: {exc}", file=sys.stderr)
        return 1
    finally:
        pool.close()


def _cmd_serve(args: argparse.Namespace) -> int:
    profile = validate_profile_name(args.profile)
    cfg = load_profile_config(profile)
    if args.host is not None:
        cfg.host = args.host
    if args.port is not None:
        cfg.port = args.port
    if args.transport is not None:
        cfg.transport = args.transport
    cfg.validate()

    print(f"Loading credentials for profile {profile!r} from macOS Keychain...")
    try:
        creds = load_credentials(profile)
        pool = _create_pool(creds, cfg)
    except (KeychainError, DatabaseProxyError, ValueError) as exc:
        print(f"Startup failed: {exc}", file=sys.stderr)
        return 1

    # Drop the local reference to the raw credential wrapper; the pool keeps
    # only what it needs to open connections lazily.
    del creds

    audit = AuditLogger(cfg.audit_log_path, profile=cfg.profile)
    app = build_asgi_app(pool, cfg, audit, disable_auth=args.no_auth)

    endpoint = "/sse" if cfg.transport == "sse" else "/mcp"
    auth_state = "enabled (Bearer token)" if (cfg.bearer_token_sha256 and not args.no_auth) else "disabled"
    print(f"sql-proxy-mcp listening on http://{cfg.host}:{cfg.port}{endpoint}")
    print(f"  profile:   {cfg.profile}")
    print(f"  transport: {cfg.transport}")
    print(f"  auth:      {auth_state}")
    print(f"  audit log: {cfg.audit_log_path}")
    print("  database:  connections are created lazily on the first tool call")

    try:
        uvicorn.run(
            app,
            host=cfg.host,
            port=cfg.port,
            log_level=args.log_level,
            access_log=False,
        )
    finally:
        pool.close()
    return 0


def _cmd_rotate_token(args: argparse.Namespace) -> int:
    profile = validate_profile_name(args.profile)
    cfg = load_profile_config(profile)
    token = generate_bearer_token()
    cfg.bearer_token_sha256 = hash_bearer_token(token)
    save_profile_config(cfg)
    print("Rotated MCP client Bearer token. Update ~/.zcode/cli/config.json with:")
    print(_format_zcode_snippet(cfg, token))
    return 0


def _cmd_delete_creds(args: argparse.Namespace) -> int:
    profile = validate_profile_name(args.profile)
    if not has_credentials(profile):
        print(f"No Keychain entry found for profile {profile!r}.")
        return 0
    try:
        delete_credentials(profile)
    except KeychainError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Deleted Keychain credentials for profile {profile!r}.")
    return 0


def _cmd_zcode_config(args: argparse.Namespace) -> int:
    profile = validate_profile_name(args.profile)
    cfg = load_profile_config(profile)
    print(_format_zcode_snippet(cfg))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sql-proxy-mcp",
        description="Persistent local HTTP/SSE read-only Oracle/PostgreSQL MCP server with macOS Keychain isolation.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser("setup", help="Store database credentials in macOS Keychain and initialize profile.")
    p_setup.add_argument("--profile", default="default", help="Profile name (default: default)")
    p_setup.add_argument("--port", type=int, default=None, help="Local listen port (default: 8787)")
    p_setup.add_argument("--transport", choices=("streamable-http", "sse"), default=None)
    p_setup.add_argument("--default-schema", default=None, help="Default schema (Oracle CURRENT_SCHEMA / PostgreSQL search_path)")
    p_setup.add_argument("--allowed-schemas", default=None, help="Comma-separated schema allowlist")
    p_setup.add_argument("--max-rows", type=int, default=None, help="Default max rows returned (default: 200)")
    p_setup.add_argument("--timeout-ms", type=int, default=None, help="Query timeout in ms (default: 15000)")
    p_setup.add_argument("--no-token", action="store_true", help="Disable local Bearer token requirement")
    p_setup.set_defaults(func=_cmd_setup)

    p_serve = sub.add_parser("serve", help="Start the persistent local HTTP/SSE MCP server.")
    p_serve.add_argument("--profile", default="default", help="Profile name (default: default)")
    p_serve.add_argument("--host", default=None, help="Loopback host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=None, help="Local listen port")
    p_serve.add_argument("--transport", choices=("streamable-http", "sse"), default=None)
    p_serve.add_argument("--no-auth", action="store_true", help="Temporarily bypass Bearer token check")
    p_serve.add_argument(
        "--skip-ping",
        action="store_true",
        help="Deprecated, no effect: the server never connects to the database at startup",
    )
    p_serve.add_argument("--log-level", default="warning", choices=("debug", "info", "warning", "error"))
    p_serve.set_defaults(func=_cmd_serve)

    p_test = sub.add_parser("test", help="Verify Keychain credentials and read-only database connectivity.")
    p_test.add_argument("--profile", default="default", help="Profile name (default: default)")
    p_test.set_defaults(func=_cmd_test)

    p_rot = sub.add_parser("rotate-token", help="Generate a new MCP client Bearer token.")
    p_rot.add_argument("--profile", default="default", help="Profile name (default: default)")
    p_rot.set_defaults(func=_cmd_rotate_token)

    p_del = sub.add_parser("delete-creds", help="Delete stored credentials from macOS Keychain.")
    p_del.add_argument("--profile", default="default", help="Profile name (default: default)")
    p_del.set_defaults(func=_cmd_delete_creds)

    p_cfg = sub.add_parser("zcode-config", help="Print canonical ~/.zcode/cli/config.json snippet.")
    p_cfg.add_argument("--profile", default="default", help="Profile name (default: default)")
    p_cfg.set_defaults(func=_cmd_zcode_config)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
