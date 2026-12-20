from __future__ import annotations

from typing import Any

from psycopg_pool import ConnectionPool

from .config import ProfileConfig
from .database import DatabaseProxyError, QueryResult
from .jdbc import parse_postgres_jdbc
from .keychain import DatabaseCredentials
from .sanitizer import sanitize_error, serialize_cell, should_mask_column
from .validator import SQLValidationError, validate_postgres_identifier, validate_readonly_sql


class PostgresReadOnlyPool:
    dialect = "postgres"

    def __init__(self, creds: DatabaseCredentials, cfg: ProfileConfig) -> None:
        self._cfg = cfg
        parsed = parse_postgres_jdbc(creds.jdbc_url)
        username = creds.username or parsed.embedded_username or ""
        password = creds.password or parsed.embedded_password or ""
        if not username or not password:
            raise DatabaseProxyError("PostgreSQL username and password are required")

        self._always_redact = tuple(
            s for s in (password, creds.jdbc_url, parsed.dsn) if s
        )
        self._sensitive_tokens = tuple(
            dict.fromkeys([*parsed.sensitive_tokens, username])
        )
        self._default_schema = (
            validate_postgres_identifier(cfg.default_schema, label="schema")
            if cfg.default_schema
            else None
        )
        self._allowed_schemas = tuple(
            validate_postgres_identifier(s, label="schema") for s in cfg.allowed_schemas
        )

        try:
            self._pool = ConnectionPool(
                conninfo=parsed.dsn,
                min_size=cfg.pool_min,
                max_size=cfg.pool_max,
                timeout=10,
                open=False,
                check=ConnectionPool.check_connection,
                kwargs={
                    "user": username,
                    "password": password,
                    "autocommit": False,
                    "connect_timeout": 10,
                    "application_name": "sql-proxy-mcp",
                    "options": (
                        "-c default_transaction_read_only=on "
                        f"-c statement_timeout={cfg.query_timeout_ms}"
                    ),
                },
            )
        except Exception as exc:
            raise DatabaseProxyError(self._clean_err(exc)) from None

    def __repr__(self) -> str:
        return f"PostgresReadOnlyPool(profile={self._cfg.profile!r}, redacted=True)"

    def _clean_err(self, exc: BaseException) -> str:
        return sanitize_error(
            exc,
            self._sensitive_tokens,
            always_redact=self._always_redact,
        )

    def _resolve_schema(self, schema: str | None) -> str | None:
        resolved = (
            validate_postgres_identifier(schema, label="schema")
            if schema
            else self._default_schema
        )
        if resolved and self._allowed_schemas and resolved not in self._allowed_schemas:
            raise SQLValidationError(
                f"Access to schema {resolved!r} is not permitted by allowed_schemas policy"
            )
        return resolved

    def _add_schema_filter(
        self,
        clauses: list[str],
        binds: dict[str, Any],
        alias: str,
        resolved_schema: str | None,
    ) -> None:
        if resolved_schema:
            clauses.append(f"{alias} = %(schema)s")
            binds["schema"] = resolved_schema
        elif self._allowed_schemas:
            placeholders = []
            for i, schema in enumerate(self._allowed_schemas):
                key = f"schema_{i}"
                placeholders.append(f"%({key})s")
                binds[key] = schema
            clauses.append(f"{alias} IN ({', '.join(placeholders)})")

    def _acquire_readonly(self):
        # The pool opens lazily here rather than in __init__: the server must be
        # able to start (and stay up) while the database is unreachable. open()
        # is idempotent in psycopg_pool and fills min_size in the background;
        # getconn waits up to its timeout for the first working connection.
        self._pool.open(wait=False)
        conn = self._pool.getconn(timeout=10)
        try:
            conn.rollback()
            with conn.cursor() as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute(
                    "SELECT set_config('statement_timeout', %s, true)",
                    (str(self._cfg.query_timeout_ms),),
                )
                if self._default_schema:
                    search_path = f'"{self._default_schema}",pg_catalog,pg_temp'
                    cur.execute(
                        "SELECT set_config('search_path', %s, true)",
                        (search_path,),
                    )
            return conn
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            self._pool.putconn(conn)
            raise

    def _release_readonly(self, conn: Any) -> None:
        try:
            conn.rollback()
        except Exception:
            pass
        finally:
            self._pool.putconn(conn)

    def ping(self) -> bool:
        try:
            conn = self._acquire_readonly()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    row = cur.fetchone()
                    return bool(row and row[0] == 1)
            finally:
                self._release_readonly(conn)
        except Exception as exc:
            raise DatabaseProxyError(self._clean_err(exc)) from None

    def list_schemas(self, *, include_system: bool = False) -> list[str]:
        if self._allowed_schemas:
            return list(self._allowed_schemas)

        try:
            conn = self._acquire_readonly()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT schema_name FROM information_schema.schemata ORDER BY schema_name")
                    schemas = [str(row[0]) for row in cur.fetchall()]
            finally:
                self._release_readonly(conn)
        except Exception as exc:
            raise DatabaseProxyError(self._clean_err(exc)) from None

        if include_system:
            return schemas
        return [
            schema
            for schema in schemas
            if schema != "information_schema" and not schema.startswith("pg_")
        ]

    def list_tables(
        self,
        *,
        schema: str | None = None,
        name_pattern: str | None = None,
        include_views: bool = True,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        effective_limit = max(1, min(limit, self._cfg.hard_max_rows))
        resolved_schema = self._resolve_schema(schema)
        binds: dict[str, Any] = {"max_rows": effective_limit}
        clauses: list[str] = []
        self._add_schema_filter(clauses, binds, "n.nspname", resolved_schema)
        if not resolved_schema and not self._allowed_schemas:
            clauses.append("n.nspname <> 'information_schema'")
            clauses.append("n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\'")

        relkinds = ("r", "p", "f", "v", "m") if include_views else ("r", "p", "f")
        placeholders = ", ".join(f"%(relkind_{i})s" for i in range(len(relkinds)))
        clauses.append(f"c.relkind IN ({placeholders})")
        for i, relkind in enumerate(relkinds):
            binds[f"relkind_{i}"] = relkind

        if name_pattern:
            clauses.append("c.relname ILIKE %(pattern)s")
            binds["pattern"] = name_pattern

        sql = (
            "SELECT n.nspname, c.relname, "
            "CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' "
            "WHEN 'f' THEN 'FOREIGN TABLE' WHEN 'p' THEN 'PARTITIONED TABLE' "
            "ELSE 'TABLE' END AS object_type, "
            "GREATEST(c.reltuples, 0)::bigint AS num_rows_estimate, "
            "pg_catalog.obj_description(c.oid, 'pg_class') AS comments "
            "FROM pg_catalog.pg_class c "
            "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY n.nspname, c.relname LIMIT %(max_rows)s"
        )

        try:
            conn = self._acquire_readonly()
            try:
                with conn.cursor() as cur:
                    cur.execute(sql, binds)
                    rows = cur.fetchall()
            finally:
                self._release_readonly(conn)
        except Exception as exc:
            raise DatabaseProxyError(self._clean_err(exc)) from None

        return [
            {
                "schema": owner,
                "table_name": table_name,
                "object_type": object_type,
                "num_rows_estimate": serialize_cell(num_rows),
                "comments": serialize_cell(comments, max_cell_chars=500),
            }
            for owner, table_name, object_type, num_rows, comments in rows
        ]

    def describe_table(
        self,
        *,
        table_name: str,
        schema: str | None = None,
    ) -> dict[str, Any]:
        clean_table = validate_postgres_identifier(table_name, label="table_name")
        resolved_schema = self._resolve_schema(schema)

        col_binds: dict[str, Any] = {"table_name": clean_table}
        col_clauses = ["c.table_name = %(table_name)s"]
        self._add_schema_filter(col_clauses, col_binds, "c.table_schema", resolved_schema)
        col_sql = (
            "SELECT c.table_schema, c.ordinal_position, c.column_name, c.data_type, "
            "c.character_maximum_length, c.numeric_precision, c.numeric_scale, "
            "c.is_nullable, pg_catalog.col_description(pc.oid, c.ordinal_position) "
            "FROM information_schema.columns c "
            "JOIN pg_catalog.pg_namespace n ON n.nspname = c.table_schema "
            "JOIN pg_catalog.pg_class pc ON pc.relnamespace = n.oid AND pc.relname = c.table_name "
            f"WHERE {' AND '.join(col_clauses)} "
            "ORDER BY c.table_schema, c.ordinal_position"
        )

        pk_binds: dict[str, Any] = {"table_name": clean_table}
        pk_clauses = [
            "tc.table_name = %(table_name)s",
            "tc.constraint_type IN ('PRIMARY KEY', 'UNIQUE')",
        ]
        self._add_schema_filter(pk_clauses, pk_binds, "tc.table_schema", resolved_schema)
        pk_sql = (
            "SELECT tc.table_schema, tc.constraint_name, tc.constraint_type, "
            "kcu.column_name, kcu.ordinal_position "
            "FROM information_schema.table_constraints tc "
            "JOIN information_schema.key_column_usage kcu "
            "ON kcu.constraint_catalog = tc.constraint_catalog "
            "AND kcu.constraint_schema = tc.constraint_schema "
            "AND kcu.constraint_name = tc.constraint_name "
            f"WHERE {' AND '.join(pk_clauses)} "
            "ORDER BY tc.table_schema, tc.constraint_name, kcu.ordinal_position"
        )

        idx_binds: dict[str, Any] = {"table_name": clean_table}
        idx_clauses = ["t.relname = %(table_name)s"]
        self._add_schema_filter(idx_clauses, idx_binds, "n.nspname", resolved_schema)
        idx_sql = (
            "SELECT n.nspname, i.relname, ix.indisunique, a.attname, key_column.ordinality "
            "FROM pg_catalog.pg_index ix "
            "JOIN pg_catalog.pg_class t ON t.oid = ix.indrelid "
            "JOIN pg_catalog.pg_class i ON i.oid = ix.indexrelid "
            "JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace "
            "JOIN LATERAL unnest(ix.indkey) WITH ORDINALITY AS key_column(attnum, ordinality) ON true "
            "JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid AND a.attnum = key_column.attnum "
            f"WHERE {' AND '.join(idx_clauses)} "
            "ORDER BY n.nspname, i.relname, key_column.ordinality"
        )

        try:
            conn = self._acquire_readonly()
            try:
                with conn.cursor() as cur:
                    cur.execute(col_sql, col_binds)
                    col_rows = cur.fetchall()
                    cur.execute(pk_sql, pk_binds)
                    pk_rows = cur.fetchall()
                    cur.execute(idx_sql, idx_binds)
                    idx_rows = cur.fetchall()
            finally:
                self._release_readonly(conn)
        except Exception as exc:
            raise DatabaseProxyError(self._clean_err(exc)) from None

        columns = [
            {
                "schema": row[0],
                "column_id": serialize_cell(row[1]),
                "column_name": row[2],
                "data_type": row[3],
                "data_length": serialize_cell(row[4]),
                "data_precision": serialize_cell(row[5]),
                "data_scale": serialize_cell(row[6]),
                "nullable": row[7] == "YES",
                "comments": serialize_cell(row[8], max_cell_chars=500),
            }
            for row in col_rows
        ]

        constraints_map: dict[tuple[str, str], dict[str, Any]] = {}
        for owner, name, constraint_type, column_name, _ in pk_rows:
            entry = constraints_map.setdefault(
                (owner, name),
                {
                    "schema": owner,
                    "constraint_name": name,
                    "type": constraint_type.replace(" ", "_"),
                    "columns": [],
                },
            )
            entry["columns"].append(column_name)

        indexes_map: dict[tuple[str, str], dict[str, Any]] = {}
        for owner, name, unique, column_name, _ in idx_rows:
            entry = indexes_map.setdefault(
                (owner, name),
                {
                    "schema": owner,
                    "index_name": name,
                    "unique": bool(unique),
                    "columns": [],
                },
            )
            entry["columns"].append(column_name)

        return {
            "table_name": clean_table,
            "schema": resolved_schema or (columns[0]["schema"] if columns else None),
            "columns": columns,
            "constraints": list(constraints_map.values()),
            "indexes": list(indexes_map.values()),
        }

    def sample_rows(
        self,
        *,
        table_name: str,
        schema: str | None = None,
        limit: int = 20,
    ) -> QueryResult:
        clean_table = validate_postgres_identifier(table_name, label="table_name")
        resolved_schema = self._resolve_schema(schema)
        effective_limit = max(1, min(limit, self._cfg.default_max_rows))
        target = f'"{resolved_schema}"."{clean_table}"' if resolved_schema else f'"{clean_table}"'
        return self._execute_select(f"SELECT * FROM {target}", effective_limit)

    def query_readonly(
        self,
        sql: str,
        *,
        max_rows: int | None = None,
    ) -> QueryResult:
        cleaned_sql = validate_readonly_sql(
            sql,
            allowed_schemas=self._allowed_schemas,
            dialect="postgres",
        )
        requested = self._cfg.default_max_rows if max_rows is None else max_rows
        effective_limit = max(1, min(int(requested), self._cfg.hard_max_rows))
        return self._execute_select(cleaned_sql, effective_limit)

    def _execute_select(self, sql: str, max_rows: int) -> QueryResult:
        try:
            conn = self._acquire_readonly()
            try:
                with conn.cursor() as cur:
                    cur.arraysize = min(max_rows + 1, 500)
                    cur.execute(sql)
                    if not cur.description:
                        return QueryResult([], [], 0, False, [])
                    col_names = [desc[0] for desc in cur.description]
                    raw_rows = cur.fetchmany(max_rows + 1)
            finally:
                self._release_readonly(conn)
        except Exception as exc:
            raise DatabaseProxyError(self._clean_err(exc)) from None

        truncated = len(raw_rows) > max_rows
        if truncated:
            raw_rows = raw_rows[:max_rows]
        mask_flags = [should_mask_column(c, self._cfg.mask_columns) for c in col_names]
        masked_columns = [c for c, flag in zip(col_names, mask_flags) if flag]
        rows = [
            {
                col_name: serialize_cell(
                    value,
                    max_cell_chars=self._cfg.max_cell_chars,
                    masked=is_masked,
                )
                for col_name, value, is_masked in zip(col_names, raw_row, mask_flags)
            }
            for raw_row in raw_rows
        ]
        return QueryResult(col_names, rows, len(rows), truncated, masked_columns)

    def close(self) -> None:
        try:
            self._pool.close()  # no-op if the pool was never opened
        except Exception:
            pass
