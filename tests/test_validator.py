import pytest

from sql_proxy_mcp.validator import (
    SQLValidationError,
    validate_oracle_identifier,
    validate_readonly_sql,
)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1 FROM DUAL",
        "SELECT 1 FROM DUAL;",
        "  /* comment */ SELECT id, name FROM orders WHERE status = 'OPEN'  ",
        "WITH cte AS (SELECT id FROM t1) SELECT * FROM cte FETCH FIRST 10 ROWS ONLY",
        "SELECT a FROM t1 UNION ALL SELECT b FROM t2",
        "SELECT LEVEL FROM DUAL CONNECT BY LEVEL <= 10",
        "SELECT dept, COUNT(*) OVER (PARTITION BY dept) FROM emp",
        "SELECT ';' AS semi FROM DUAL",
    ],
)
def test_valid_readonly_queries(sql: str):
    cleaned = validate_readonly_sql(sql)
    assert not cleaned.endswith(";")


@pytest.mark.parametrize(
    "sql",
    [
        "",
        "   ",
        ";",
        "INSERT INTO t VALUES (1)",
        "UPDATE t SET a = 1",
        "DELETE FROM t",
        "DROP TABLE t",
        "TRUNCATE TABLE t",
        "CREATE TABLE t (id NUMBER)",
        "ALTER TABLE t ADD (x NUMBER)",
        "ALTER SESSION SET CURRENT_SCHEMA = SYS",
        "GRANT SELECT ON t TO public",
        "MERGE INTO t USING s ON (t.id = s.id) WHEN MATCHED THEN UPDATE SET t.a = 1",
        "SELECT * FROM t FOR UPDATE",
        "SELECT a INTO v_a FROM t",
        "SELECT 1 FROM DUAL; DROP TABLE t",
        "SELECT 1 FROM DUAL; SELECT 2 FROM DUAL",
        "BEGIN NULL; END;",
        "EXPLAIN PLAN FOR SELECT 1 FROM DUAL",
        "COMMIT",
        "ROLLBACK",
    ],
)
def test_blocked_queries(sql: str):
    with pytest.raises(SQLValidationError):
        validate_readonly_sql(sql)


def test_allowed_schemas_enforcement():
    assert validate_readonly_sql("SELECT * FROM APP.ORDERS", allowed_schemas=["APP"]) == (
        "SELECT * FROM APP.ORDERS"
    )
    assert validate_readonly_sql("SELECT * FROM ORDERS", allowed_schemas=["APP"]) == (
        "SELECT * FROM ORDERS"
    )
    with pytest.raises(SQLValidationError):
        validate_readonly_sql("SELECT * FROM HR.SALARIES", allowed_schemas=["APP"])


def test_validate_oracle_identifier():
    assert validate_oracle_identifier("orders_2026") == "ORDERS_2026"
    assert validate_oracle_identifier("V$SESSION") == "V$SESSION"
    with pytest.raises(SQLValidationError):
        validate_oracle_identifier("orders; DROP TABLE x")
    with pytest.raises(SQLValidationError):
        validate_oracle_identifier("123BAD")


from sql_proxy_mcp.validator import validate_postgres_identifier


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, payload FROM app.events WHERE created_at > now() - interval '1 day'",
        "WITH recent AS (SELECT id FROM app.events ORDER BY id DESC LIMIT 10) SELECT * FROM recent",
        "SELECT a FROM app.t1 UNION ALL SELECT b FROM app.t2",
    ],
)
def test_valid_postgres_readonly_queries(sql: str):
    cleaned = validate_readonly_sql(sql, dialect="postgres", allowed_schemas=["app"])
    assert not cleaned.endswith(";")


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE app.t SET a = 1",
        "WITH changed AS (DELETE FROM app.t RETURNING *) SELECT * FROM changed",
        "SELECT * INTO TEMP copied FROM app.t",
        "SELECT * FROM app.t FOR SHARE",
        "CALL app.refresh_data()",
        "COPY app.t TO '/tmp/t.csv'",
        "SELECT 1; SELECT 2",
    ],
)
def test_blocked_postgres_queries(sql: str):
    with pytest.raises(SQLValidationError):
        validate_readonly_sql(sql, dialect="postgres")


def test_postgres_allowed_schemas_are_case_aware_for_quoted_identifiers():
    assert validate_readonly_sql(
        "SELECT * FROM APP.ORDERS", dialect="postgres", allowed_schemas=["app"]
    )
    with pytest.raises(SQLValidationError):
        validate_readonly_sql(
            'SELECT * FROM "APP".ORDERS', dialect="postgres", allowed_schemas=["app"]
        )


def test_validate_postgres_identifier():
    assert validate_postgres_identifier("Orders_2026") == "orders_2026"
    assert validate_postgres_identifier("_private") == "_private"
    with pytest.raises(SQLValidationError):
        validate_postgres_identifier("orders; DROP TABLE x")
    with pytest.raises(SQLValidationError):
        validate_postgres_identifier("123bad")
