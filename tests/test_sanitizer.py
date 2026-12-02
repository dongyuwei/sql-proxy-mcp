import datetime as dt
import decimal

from sql_proxy_mcp.sanitizer import sanitize_error, serialize_cell, should_mask_column


def test_sanitize_error_scrubs_secrets_and_preserves_ora_code():
    err = (
        "DPY-6005: cannot connect to database (CONNECTION_ID=abc). "
        "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=10.1.2.3)(PORT=1521))"
        "(CONNECT_DATA=(SERVICE_NAME=PROD_SVC))) user=hr pass=My$ecret!"
    )
    cleaned = sanitize_error(
        err,
        sensitive_tokens=("10.1.2.3", "1521", "PROD_SVC", "hr"),
        always_redact=("My$ecret!",),
    )
    assert "10.1.2.3" not in cleaned
    assert "1521" not in cleaned
    assert "PROD_SVC" not in cleaned
    assert "My$ecret!" not in cleaned
    assert "user=[REDACTED]" in cleaned
    assert "DPY-6005" in cleaned


def test_sanitize_error_short_token_does_not_corrupt_normal_words():
    cleaned = sanitize_error("ORA-00942: three rows failed for user hr", sensitive_tokens=("hr",))
    assert "three" in cleaned
    assert "user [REDACTED]" in cleaned


def test_mask_and_serialize_cells():
    assert should_mask_column("USER_PASSWORD_HASH", ["password", "token"])
    assert not should_mask_column("ORDER_STATUS", ["password", "token"])

    assert serialize_cell("plain", masked=True) == "***REDACTED***"
    assert serialize_cell(None, masked=True) is None
    assert serialize_cell(decimal.Decimal("42")) == 42
    assert serialize_cell(decimal.Decimal("42.50")) == 42.5
    assert serialize_cell(dt.date(2026, 12, 1)) == "2026-12-01"
    assert serialize_cell(b"\x01\x02\x03").startswith("<BINARY 3B b64:")
    assert serialize_cell(b"x" * 100) == "<BINARY 100 bytes>"
    long_text = "a" * 300
    truncated = serialize_cell(long_text, max_cell_chars=100)
    assert truncated.startswith("a" * 100)
    assert "truncated 200 chars" in truncated

    class FakeLob:
        def read(self, offset=1, amount=None):
            return "hello-lob"

    assert serialize_cell(FakeLob()) == "hello-lob"


def test_sanitize_error_scrubs_postgres_urls_and_password():
    err = (
        "connection to postgresql://ro:MySecret@db.internal:5432/appdb failed; "
        "jdbc:postgresql://ro:MySecret@db.internal:5432/appdb"
    )
    cleaned = sanitize_error(
        err,
        sensitive_tokens=("db.internal", "5432", "appdb", "ro"),
        always_redact=("MySecret",),
    )
    assert "MySecret" not in cleaned
    assert "db.internal" not in cleaned
    assert "appdb" not in cleaned
    assert "postgresql://[REDACTED]" in cleaned
    assert "jdbc:postgresql:[REDACTED]" in cleaned
