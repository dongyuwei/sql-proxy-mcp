from __future__ import annotations

import threading
from typing import Any

import oracledb

from .config import ProfileConfig
from .database import DatabaseProxyError, QueryResult, ReadOnlyDatabaseBackend
from .jdbc import parse_oracle_jdbc
from .keychain import OracleCredentials
from .sanitizer import sanitize_error, serialize_cell, should_mask_column
from .validator import SQLValidationError, validate_oracle_identifier, validate_readonly_sql

OracleProxyError = DatabaseProxyError
ReadOnlyOracleBackend = ReadOnlyDatabaseBackend

ORACLE_SYSTEM_SCHEMAS = frozenset(
    {
        "ANONYMOUS",
        "APPQOSSYS",
        "AUDSYS",
        "CTXSYS",
        "DBSFWUSER",
        "DBSNMP",
        "DIP",
        "DVSYS",
        "GGSYS",
        "GSMADMIN_INTERNAL",
        "GSMCATUSER",
        "GSMUSER",
        "LBACSYS",
        "MDDATA",
        "MDSYS",
        "OJVMSYS",
        "OLAPSYS",
        "ORACLE_OCM",
        "ORDDATA",
        "ORDPLUGINS",
        "ORDSYS",
        "OUTLN",
        "REMOTE_SCHEDULER_AGENT",
        "SI_INFORMTN_SCHEMA",
        "SPATIAL_CSW_ADMIN_USR",
        "SYS",
        "SYS$UMF",
        "SYSBACKUP",
        "SYSDG",
        "SYSKM",
        "SYSRAC",
        "SYSTEM",
        "WMSYS",
        "XDB",
        "XS$NULL",
    }
)


class OracleReadOnlyPool:
    """Thin-mode Oracle read-only pool enforcing SET TRANSACTION READ ONLY."""

    dialect = "oracle"

    def __init__(self, creds: OracleCredentials, cfg: ProfileConfig) -> None:
        self._cfg = cfg
        parsed = parse_oracle_jdbc(creds.jdbc_url)
        username = creds.username or parsed.embedded_username or ""
        password = creds.password or parsed.embedded_password or ""
        if not username or not password:
            raise OracleProxyError("Oracle username and password are required")

        self._always_redact = tuple(s for s in (password, creds.jdbc_url) if s)
        self._sensitive_tokens = tuple(
            dict.fromkeys([*parsed.sensitive_tokens, username])
        )
        self._default_schema = (
            validate_oracle_identifier(cfg.default_schema, label="schema")
            if cfg.default_schema
            else None
        )
        self._allowed_schemas = tuple(
            validate_oracle_identifier(s, label="schema") for s in cfg.allowed_schemas
        )

        # Pool creation is deferred to the first acquire: create_pool opens
        # `min` connections immediately, and the server must be able to start
        # (and stay up) while the database is unreachable.
        self._pool = None
        self._pool_lock = threading.Lock()
        self._pool_params = {
            "user": username,
            "password": password,
            "dsn": parsed.dsn,
            "min": cfg.pool_min,
            "max": cfg.pool_max,
            "increment": 1,
            "timeout": 60,
            "wait_timeout": 10_000,
        }

    def _ensure_pool(self):
        with self._pool_lock:
            if self._pool is None:
                try:
                    self._pool = oracledb.create_pool(**self._pool_params)
                except Exception as exc:
                    raise OracleProxyError(self._clean_err(exc)) from None
            return self._pool

    def __repr__(self) -> str:
        return f"OracleReadOnlyPool(profile={self._cfg.profile!r}, redacted=True)"

    def _clean_err(self, exc: BaseException) -> str:
        return sanitize_error(
            exc,
            self._sensitive_tokens,
            always_redact=self._always_redact,
        )

    def _resolve_schema(self, schema: str | None) -> str | None:
        resolved = (
            validate_oracle_identifier(schema, label="schema")
            if schema
            else self._default_schema
        )
        if resolved and self._allowed_schemas and resolved not in self._allowed_schemas:
            raise SQLValidationError(
                f"Access to schema {resolved!r} is not permitted by allowed_schemas policy"
            )
        return resolved

    # Codes Oracle drivers return when the pooled connection/session is already gone.
    _DEAD_CONN_MARKERS = (
        "DPY-1001",  # not connected to database
        "DPY-4011",  # connection was closed
        "ORA-03113",  # end-of-file on communication channel
        "ORA-03114",  # not connected to ORACLE
        "ORA-03135",  # connection lost
        "ORA-12537",  # connection closed
        "ORA-12541",  # no listener
        "ORA-12170",  # connect timeout
    )

    @classmethod
    def _is_dead_connection(cls, exc: BaseException) -> bool:
        text = str(exc)
        return any(marker in text for marker in cls._DEAD_CONN_MARKERS)

    def _discard(self, conn: Any) -> None:
        if self._pool is None:
            return
        try:
            self._pool.drop(conn)
        except Exception:
            try:
                self._pool.release(conn)
            except Exception:
                pass

    def _acquire_readonly(self, attempts: int = 2):
        # A pooled session can die while idle (VPN drop, DB-side kill); retry once on a
        # fresh connection instead of surfacing DPY-1001 to the caller.
        for attempt in range(attempts):
            conn = None
            try:
                conn = self._ensure_pool().acquire()
                conn.call_timeout = self._cfg.query_timeout_ms
                with conn.cursor() as cur:
                    if self._default_schema:
                        cur.execute(f'ALTER SESSION SET CURRENT_SCHEMA = "{self._default_schema}"')
                    cur.execute("SET TRANSACTION READ ONLY")
                return conn
            except Exception as exc:
                if conn is not None:
                    self._discard(conn)
                if attempt + 1 < attempts and self._is_dead_connection(exc):
                    continue
                raise

    def _release_readonly(self, conn: Any) -> None:
        try:
            conn.rollback()
        except Exception:
            pass
        finally:
            self._pool.release(conn)

    def ping(self) -> bool:
        try:
            conn = self._acquire_readonly()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 FROM DUAL")
                    row = cur.fetchone()
                    return bool(row and row[0] == 1)
            finally:
                self._release_readonly(conn)
        except Exception as exc:
            raise OracleProxyError(self._clean_err(exc)) from None

    def list_schemas(self, *, include_system: bool = False) -> list[str]:
        if self._allowed_schemas:
            return list(self._allowed_schemas)

        sql = "SELECT DISTINCT OWNER FROM ALL_TABLES ORDER BY OWNER"
        try:
            conn = self._acquire_readonly()
            try:
                with conn.cursor() as cur:
                    cur.execute(sql)
                    owners = [str(r[0]) for r in cur.fetchall()]
            finally:
                self._release_readonly(conn)
        except Exception as exc:
            raise OracleProxyError(self._clean_err(exc)) from None

        if include_system:
            return owners
        return [
            owner
            for owner in owners
            if owner not in ORACLE_SYSTEM_SCHEMAS and not owner.startswith("APEX_")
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
        where_clauses: list[str] = []

        if resolved_schema:
            where_clauses.append("OWNER = :owner")
            binds["owner"] = resolved_schema
        elif self._allowed_schemas:
            placeholders = ", ".join(f":s{i}" for i in range(len(self._allowed_schemas)))
            where_clauses.append(f"OWNER IN ({placeholders})")
            for i, s in enumerate(self._allowed_schemas):
                binds[f"s{i}"] = s

        if name_pattern:
            where_clauses.append("UPPER(TABLE_NAME) LIKE UPPER(:pattern)")
            binds["pattern"] = name_pattern

        where_sql = (" WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        if include_views:
            inner = (
                "SELECT t.OWNER, t.TABLE_NAME, 'TABLE' AS OBJECT_TYPE, t.NUM_ROWS, c.COMMENTS "
                "FROM ALL_TABLES t "
                "LEFT JOIN ALL_TAB_COMMENTS c "
                "  ON c.OWNER = t.OWNER AND c.TABLE_NAME = t.TABLE_NAME "
                "UNION ALL "
                "SELECT v.OWNER, v.VIEW_NAME AS TABLE_NAME, 'VIEW' AS OBJECT_TYPE, "
                "       CAST(NULL AS NUMBER) AS NUM_ROWS, c.COMMENTS "
                "FROM ALL_VIEWS v "
                "LEFT JOIN ALL_TAB_COMMENTS c "
                "  ON c.OWNER = v.OWNER AND c.TABLE_NAME = v.VIEW_NAME"
            )
        else:
            inner = (
                "SELECT t.OWNER, t.TABLE_NAME, 'TABLE' AS OBJECT_TYPE, t.NUM_ROWS, c.COMMENTS "
                "FROM ALL_TABLES t "
                "LEFT JOIN ALL_TAB_COMMENTS c "
                "  ON c.OWNER = t.OWNER AND c.TABLE_NAME = t.TABLE_NAME"
            )

        sql = (
            "SELECT OWNER, TABLE_NAME, OBJECT_TYPE, NUM_ROWS, COMMENTS FROM ("
            f"SELECT OWNER, TABLE_NAME, OBJECT_TYPE, NUM_ROWS, COMMENTS "
            f"FROM ({inner}){where_sql} "
            "ORDER BY OWNER, TABLE_NAME"
            ") WHERE ROWNUM <= :max_rows"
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
            raise OracleProxyError(self._clean_err(exc)) from None

        result: list[dict[str, Any]] = []
        for owner, table_name, obj_type, num_rows, comments in rows:
            if (
                not resolved_schema
                and not self._allowed_schemas
                and (owner in ORACLE_SYSTEM_SCHEMAS or str(owner).startswith("APEX_"))
            ):
                continue
            result.append(
                {
                    "schema": owner,
                    "table_name": table_name,
                    "object_type": obj_type,
                    "num_rows_estimate": serialize_cell(num_rows),
                    "comments": serialize_cell(comments, max_cell_chars=500),
                }
            )
        return result

    def describe_table(
        self,
        *,
        table_name: str,
        schema: str | None = None,
    ) -> dict[str, Any]:
        clean_table = validate_oracle_identifier(table_name, label="table_name")
        resolved_schema = self._resolve_schema(schema)

        binds: dict[str, Any] = {"table_name": clean_table}
        owner_filter = ""
        if resolved_schema:
            owner_filter = " AND c.OWNER = :owner"
            binds["owner"] = resolved_schema
        elif self._allowed_schemas:
            placeholders = ", ".join(f":s{i}" for i in range(len(self._allowed_schemas)))
            owner_filter = f" AND c.OWNER IN ({placeholders})"
            for i, s in enumerate(self._allowed_schemas):
                binds[f"s{i}"] = s

        col_sql = (
            "SELECT c.OWNER, c.COLUMN_ID, c.COLUMN_NAME, c.DATA_TYPE, c.DATA_LENGTH, "
            "       c.DATA_PRECISION, c.DATA_SCALE, c.NULLABLE, cc.COMMENTS "
            "FROM ALL_TAB_COLUMNS c "
            "LEFT JOIN ALL_COL_COMMENTS cc "
            "  ON cc.OWNER = c.OWNER AND cc.TABLE_NAME = c.TABLE_NAME AND cc.COLUMN_NAME = c.COLUMN_NAME "
            f"WHERE c.TABLE_NAME = :table_name{owner_filter} "
            "ORDER BY c.OWNER, c.COLUMN_ID"
        )
        pk_sql = (
            "SELECT cons.OWNER, cons.CONSTRAINT_NAME, cons.CONSTRAINT_TYPE, cols.COLUMN_NAME, cols.POSITION "
            "FROM ALL_CONSTRAINTS cons "
            "JOIN ALL_CONS_COLUMNS cols "
            "  ON cons.OWNER = cols.OWNER AND cons.CONSTRAINT_NAME = cols.CONSTRAINT_NAME "
            f"WHERE cons.TABLE_NAME = :table_name AND cons.CONSTRAINT_TYPE IN ('P', 'U')"
            f"{owner_filter.replace('c.OWNER', 'cons.OWNER')} "
            "ORDER BY cons.OWNER, cons.CONSTRAINT_NAME, cols.POSITION"
        )
        idx_sql = (
            "SELECT i.OWNER, i.INDEX_NAME, i.UNIQUENESS, ic.COLUMN_NAME, ic.COLUMN_POSITION "
            "FROM ALL_INDEXES i "
            "JOIN ALL_IND_COLUMNS ic "
            "  ON i.OWNER = ic.INDEX_OWNER AND i.INDEX_NAME = ic.INDEX_NAME "
            f"WHERE i.TABLE_NAME = :table_name"
            f"{owner_filter.replace('c.OWNER', 'i.TABLE_OWNER')} "
            "ORDER BY i.OWNER, i.INDEX_NAME, ic.COLUMN_POSITION"
        )

        try:
            conn = self._acquire_readonly()
            try:
                with conn.cursor() as cur:
                    cur.execute(col_sql, binds)
                    col_rows = cur.fetchall()
                    cur.execute(pk_sql, binds)
                    pk_rows = cur.fetchall()
                    cur.execute(idx_sql, binds)
                    idx_rows = cur.fetchall()
            finally:
                self._release_readonly(conn)
        except Exception as exc:
            raise OracleProxyError(self._clean_err(exc)) from None

        columns = [
            {
                "schema": r[0],
                "column_id": serialize_cell(r[1]),
                "column_name": r[2],
                "data_type": r[3],
                "data_length": serialize_cell(r[4]),
                "data_precision": serialize_cell(r[5]),
                "data_scale": serialize_cell(r[6]),
                "nullable": r[7] == "Y",
                "comments": serialize_cell(r[8], max_cell_chars=500),
            }
            for r in col_rows
        ]

        constraints_map: dict[tuple[str, str], dict[str, Any]] = {}
        for owner, cname, ctype, col_name, _ in pk_rows:
            entry = constraints_map.setdefault(
                (owner, cname),
                {
                    "schema": owner,
                    "constraint_name": cname,
                    "type": "PRIMARY_KEY" if ctype == "P" else "UNIQUE",
                    "columns": [],
                },
            )
            entry["columns"].append(col_name)

        indexes_map: dict[tuple[str, str], dict[str, Any]] = {}
        for owner, iname, uniqueness, col_name, _ in idx_rows:
            entry = indexes_map.setdefault(
                (owner, iname),
                {
                    "schema": owner,
                    "index_name": iname,
                    "unique": uniqueness == "UNIQUE",
                    "columns": [],
                },
            )
            entry["columns"].append(col_name)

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
        clean_table = validate_oracle_identifier(table_name, label="table_name")
        resolved_schema = self._resolve_schema(schema)
        effective_limit = max(1, min(limit, self._cfg.default_max_rows))
        target = f'"{resolved_schema}"."{clean_table}"' if resolved_schema else f'"{clean_table}"'
        sql = f"SELECT * FROM {target}"
        return self._execute_select(sql, effective_limit)

    def query_readonly(
        self,
        sql: str,
        *,
        max_rows: int | None = None,
    ) -> QueryResult:
        cleaned_sql = validate_readonly_sql(sql, allowed_schemas=self._allowed_schemas)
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
                        return QueryResult(
                            columns=[],
                            rows=[],
                            row_count=0,
                            truncated=False,
                            masked_columns=[],
                        )
                    col_names = [desc[0] for desc in cur.description]
                    raw_rows = cur.fetchmany(max_rows + 1)
            finally:
                self._release_readonly(conn)
        except Exception as exc:
            raise OracleProxyError(self._clean_err(exc)) from None

        truncated = len(raw_rows) > max_rows
        if truncated:
            raw_rows = raw_rows[:max_rows]

        mask_flags = [should_mask_column(c, self._cfg.mask_columns) for c in col_names]
        masked_columns = [c for c, flag in zip(col_names, mask_flags) if flag]

        rows: list[dict[str, Any]] = []
        for raw_row in raw_rows:
            row_dict: dict[str, Any] = {}
            for col_name, val, is_masked in zip(col_names, raw_row, mask_flags):
                row_dict[col_name] = serialize_cell(
                    val,
                    max_cell_chars=self._cfg.max_cell_chars,
                    masked=is_masked,
                )
            rows.append(row_dict)

        return QueryResult(
            columns=col_names,
            rows=rows,
            row_count=len(rows),
            truncated=truncated,
            masked_columns=masked_columns,
        )

    def close(self) -> None:
        if self._pool is None:
            return
        try:
            self._pool.close(force=True)
        except Exception:
            pass
