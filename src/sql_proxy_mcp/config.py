from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal

from .keychain import validate_profile_name

TransportType = Literal["streamable-http", "sse"]
DatabaseType = Literal["oracle", "postgres"]

DEFAULT_MASK_COLUMNS: list[str] = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "access_key",
    "ssn",
    "id_card",
    "id_number",
    "credit_card",
    "bank_account",
]

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def config_dir() -> Path:
    base = Path(os.environ.get("SQL_PROXY_MCP_CONFIG_DIR", "~/.config/sql-proxy-mcp")).expanduser()
    return base


def default_audit_log_path() -> str:
    base = Path(
        os.environ.get("SQL_PROXY_MCP_STATE_DIR", "~/.local/state/sql-proxy-mcp")
    ).expanduser()
    return str(base / "audit.jsonl")


@dataclass
class ProfileConfig:
    """Non-secret profile configuration stored on disk.

    Database JDBC URL, username, and password are NEVER stored here; they live
    exclusively in macOS Keychain. For MCP client auth, only the SHA-256 hash
    of the bearer token is persisted.
    """

    profile: str = "default"
    database: DatabaseType = "oracle"
    host: str = "127.0.0.1"
    port: int = 8787
    transport: TransportType = "streamable-http"
    default_schema: str | None = None
    allowed_schemas: list[str] = field(default_factory=list)
    default_max_rows: int = 200
    hard_max_rows: int = 1000
    query_timeout_ms: int = 15000
    max_cell_chars: int = 2000
    pool_min: int = 1
    pool_max: int = 4
    mask_columns: list[str] = field(default_factory=lambda: list(DEFAULT_MASK_COLUMNS))
    bearer_token_sha256: str | None = None
    audit_log_path: str = field(default_factory=default_audit_log_path)

    def validate(self) -> None:
        validate_profile_name(self.profile)
        if self.database not in ("oracle", "postgres"):
            raise ValueError("database must be 'oracle' or 'postgres'")
        if self.host not in LOOPBACK_HOSTS:
            raise ValueError(
                f"Refusing to bind to non-loopback host {self.host!r}; "
                f"must be one of {sorted(LOOPBACK_HOSTS)}"
            )
        if not (1024 <= self.port <= 65535):
            raise ValueError("port must be between 1024 and 65535")
        if self.transport not in ("streamable-http", "sse"):
            raise ValueError("transport must be 'streamable-http' or 'sse'")
        if self.default_max_rows < 1 or self.hard_max_rows < self.default_max_rows:
            raise ValueError("default_max_rows must be >= 1 and <= hard_max_rows")
        if self.query_timeout_ms < 500 or self.query_timeout_ms > 300_000:
            raise ValueError("query_timeout_ms must be between 500 and 300000")
        if self.max_cell_chars < 64:
            raise ValueError("max_cell_chars must be >= 64")
        if self.pool_min < 0 or self.pool_max < 1 or self.pool_min > self.pool_max:
            raise ValueError("pool_min must be >= 0 and pool_max must be >= pool_min and >= 1")


def profile_config_path(profile: str) -> Path:
    validate_profile_name(profile)
    return config_dir() / f"{profile}.json"


def save_profile_config(cfg: ProfileConfig) -> Path:
    cfg.validate()
    path = profile_config_path(cfg.profile)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp_path = path.with_suffix(".json.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(asdict(cfg), fh, indent=2)
        fh.write("\n")
    os.replace(tmp_path, path)
    os.chmod(path, 0o600)
    return path


def load_profile_config(profile: str) -> ProfileConfig:
    path = profile_config_path(profile)
    if not path.exists():
        cfg = ProfileConfig(profile=profile)
        cfg.validate()
        return cfg

    raw = json.loads(path.read_text(encoding="utf-8"))
    database = raw.get("database", "oracle")
    allowed_schemas = [s for s in raw.get("allowed_schemas", []) if s]
    if database == "oracle":
        allowed_schemas = [s.upper() for s in allowed_schemas]
    cfg = ProfileConfig(
        profile=raw.get("profile", profile),
        database=database,
        host=raw.get("host", "127.0.0.1"),
        port=int(raw.get("port", 8787)),
        transport=raw.get("transport", "streamable-http"),
        default_schema=raw.get("default_schema"),
        allowed_schemas=allowed_schemas,
        default_max_rows=int(raw.get("default_max_rows", 200)),
        hard_max_rows=int(raw.get("hard_max_rows", 1000)),
        query_timeout_ms=int(raw.get("query_timeout_ms", 15000)),
        max_cell_chars=int(raw.get("max_cell_chars", 2000)),
        pool_min=int(raw.get("pool_min", 1)),
        pool_max=int(raw.get("pool_max", 4)),
        mask_columns=list(raw.get("mask_columns", DEFAULT_MASK_COLUMNS)),
        bearer_token_sha256=raw.get("bearer_token_sha256"),
        audit_log_path=raw.get("audit_log_path", default_audit_log_path()),
    )
    cfg.validate()
    return cfg


def generate_bearer_token() -> str:
    return "spmcp_" + secrets.token_urlsafe(32)


def hash_bearer_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_bearer_token(token: str, expected_sha256: str) -> bool:
    actual = hash_bearer_token(token)
    return hmac.compare_digest(actual, expected_sha256)
