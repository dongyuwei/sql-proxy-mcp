import os
import stat
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from sql_proxy_mcp.config import (
    ProfileConfig,
    generate_bearer_token,
    hash_bearer_token,
    load_profile_config,
    save_profile_config,
    verify_bearer_token,
)
from sql_proxy_mcp.keychain import (
    decode_credentials_payload,
    encode_credentials_payload,
    save_credentials,
)


def test_profile_config_roundtrip_and_permissions(tmp_path, monkeypatch):
    monkeypatch.setenv("SQL_PROXY_MCP_CONFIG_DIR", str(tmp_path))
    token = generate_bearer_token()
    cfg = ProfileConfig(
        profile="erp",
        port=8899,
        default_schema="APP",
        allowed_schemas=["APP", "REPORT"],
        bearer_token_sha256=hash_bearer_token(token),
    )
    saved = save_profile_config(cfg)
    assert stat.S_IMODE(os.stat(saved).st_mode) == 0o600
    assert token not in saved.read_text(encoding="utf-8")

    loaded = load_profile_config("erp")
    assert loaded.port == 8899
    assert loaded.allowed_schemas == ["APP", "REPORT"]
    assert verify_bearer_token(token, loaded.bearer_token_sha256 or "")
    assert not verify_bearer_token("wrong-token", loaded.bearer_token_sha256 or "")


def test_profile_config_rejects_non_loopback():
    cfg = ProfileConfig(host="0.0.0.0")
    with pytest.raises(ValueError, match="non-loopback"):
        cfg.validate()


def test_keychain_payload_roundtrip_special_chars():
    pwd = 'p@$$ "quotes" \n 中文 !#'
    encoded = encode_credentials_payload("jdbc:oracle:thin:@//h:1521/s", "ro", pwd)
    assert encoded.startswith("b64:")
    creds = decode_credentials_payload("prod", encoded)
    assert creds.jdbc_url == "jdbc:oracle:thin:@//h:1521/s"
    assert creds.username == "ro"
    assert creds.password == pwd
    assert pwd not in repr(creds)

    # Also handle hex-wrapped output from `security -w`
    creds_from_hex = decode_credentials_payload("prod", encoded.encode("ascii").hex())
    assert creds_from_hex.password == pwd


def test_save_credentials_uses_stdin_and_empty_trust_acl():
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch("sql_proxy_mcp.keychain.sys.platform", "darwin"), patch(
        "sql_proxy_mcp.keychain.subprocess.run", side_effect=fake_run
    ):
        save_credentials("prod", "jdbc:oracle:thin:@//db:1521/ORCL", "ro", "TopSecret!")

    assert len(calls) == 2
    add_cmd, add_kwargs = calls[1]
    assert add_cmd == ["/usr/bin/security", "-i"]
    # Plaintext secret must never appear in argv or stdin
    assert "TopSecret!" not in " ".join(add_cmd)
    assert "TopSecret!" not in add_kwargs["input"]
    assert '-T ""' in add_kwargs["input"]
    assert "-X " in add_kwargs["input"]


def test_postgres_profile_roundtrip_preserves_schema_case(tmp_path, monkeypatch):
    monkeypatch.setenv("SQL_PROXY_MCP_CONFIG_DIR", str(tmp_path))
    cfg = ProfileConfig(
        profile="analytics",
        database="postgres",
        default_schema="reporting",
        allowed_schemas=["reporting", "app_read"],
    )
    save_profile_config(cfg)

    loaded = load_profile_config("analytics")
    assert loaded.database == "postgres"
    assert loaded.default_schema == "reporting"
    assert loaded.allowed_schemas == ["reporting", "app_read"]
