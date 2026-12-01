import pytest

from sql_proxy_mcp.jdbc import parse_oracle_jdbc


def test_parse_thin_service_slash():
    parsed = parse_oracle_jdbc("jdbc:oracle:thin:@//db.internal.local:1521/ORCLPDB1")
    assert "HOST=db.internal.local" in parsed.dsn
    assert "PORT=1521" in parsed.dsn
    assert "SERVICE_NAME=ORCLPDB1" in parsed.dsn
    assert "db.internal.local" in parsed.sensitive_tokens
    assert "ORCLPDB1" in parsed.sensitive_tokens
    assert "db.internal.local" not in repr(parsed)


def test_parse_thin_sid_colon():
    parsed = parse_oracle_jdbc("jdbc:oracle:thin:@10.20.30.40:1522:PRODDB")
    assert "HOST=10.20.30.40" in parsed.dsn
    assert "PORT=1522" in parsed.dsn
    assert "SID=PRODDB" in parsed.dsn


def test_parse_thin_embedded_credentials_and_query_params():
    parsed = parse_oracle_jdbc(
        "jdbc:oracle:thin:ro_user/s3cr3t@//oracle.corp:1521/SVC?oracle.net.CONNECT_TIMEOUT=5000"
    )
    assert parsed.embedded_username == "ro_user"
    assert parsed.embedded_password == "s3cr3t"
    assert "SERVICE_NAME=SVC" in parsed.dsn
    assert "s3cr3t" not in parsed.dsn
    assert "s3cr3t" in parsed.sensitive_tokens


def test_parse_tcps():
    parsed = parse_oracle_jdbc("jdbc:oracle:thin:@tcps://secure.corp:2484/FINPDB")
    assert "PROTOCOL=TCPS" in parsed.dsn
    assert "PORT=2484" in parsed.dsn
    assert "SERVICE_NAME=FINPDB" in parsed.dsn


def test_parse_tns_descriptor():
    tns = (
        "jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=ora01.local)(PORT=1521))"
        "(CONNECT_DATA=(SERVICE_NAME=ERP)))"
    )
    parsed = parse_oracle_jdbc(tns)
    assert parsed.dsn.startswith("(DESCRIPTION=")
    assert "ora01.local" in parsed.sensitive_tokens
    assert "ERP" in parsed.sensitive_tokens


def test_parse_invalid_raises():
    with pytest.raises(ValueError):
        parse_oracle_jdbc("")
    with pytest.raises(ValueError):
        parse_oracle_jdbc("jdbc:postgresql://localhost:5432/mydb")
