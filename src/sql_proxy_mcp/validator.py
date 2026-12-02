from __future__ import annotations

import re
from collections.abc import Sequence

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError
from sqlglot.tokens import TokenType, Tokenizer

class SQLValidationError(ValueError):
    """Raised when a SQL statement or identifier violates read-only policy."""


_FORBIDDEN_EXP_NAMES = (
    "Insert",
    "Update",
    "Delete",
    "Merge",
    "Create",
    "Drop",
    "Alter",
    "Grant",
    "Revoke",
    "Commit",
    "Rollback",
    "Transaction",
    "TruncateTable",
    "Command",
    "Lock",
    "Into",
    "Set",
    "Pragma",
    "Execute",
    "Copy",
    "LoadData",
    "Kill",
)

_FORBIDDEN_EXPS = tuple(
    getattr(exp, name) for name in _FORBIDDEN_EXP_NAMES if hasattr(exp, name)
)
_ALLOWED_ROOT_EXPS = (exp.Select, exp.Union, exp.Intersect, exp.Except, exp.Subquery)
_ORACLE_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_$#]{0,127}$")
_POSTGRES_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,62}$")
_TOKENIZER = Tokenizer()


def validate_readonly_sql(
    sql: str,
    *,
    allowed_schemas: Sequence[str] = (),
    dialect: str = "oracle",
) -> str:
    """Validate one read-only SELECT statement and return it without a trailing semicolon."""
    if dialect not in ("oracle", "postgres"):
        raise ValueError("dialect must be 'oracle' or 'postgres'")
    raw = sql.strip()
    if not raw:
        raise SQLValidationError("SQL must not be empty")

    try:
        tokens = _TOKENIZER.tokenize(raw)
    except Exception as exc:
        raise SQLValidationError(f"Unable to tokenize SQL: {exc}") from exc

    semicolon_positions = [
        idx for idx, tok in enumerate(tokens) if tok.token_type == TokenType.SEMICOLON
    ]
    if semicolon_positions:
        if len(semicolon_positions) > 1 or semicolon_positions[0] != len(tokens) - 1:
            raise SQLValidationError("Multiple SQL statements are not allowed")
        raw = raw[: tokens[-1].start].rstrip()
        if not raw:
            raise SQLValidationError("SQL must not be empty")

    try:
        parsed = sqlglot.parse(raw, read=dialect)
    except ParseError as exc:
        raise SQLValidationError(f"SQL parse error (rejected fail-closed): {exc}") from exc

    statements = [node for node in parsed if node is not None]
    if len(statements) != 1:
        raise SQLValidationError("Exactly one SQL statement is required")

    root = statements[0]
    if not isinstance(root, _ALLOWED_ROOT_EXPS):
        raise SQLValidationError(
            f"Only read-only SELECT queries are allowed (got {type(root).__name__})"
        )

    for node in root.walk():
        if isinstance(node, _FORBIDDEN_EXPS):
            raise SQLValidationError(
                f"Disallowed SQL construct in read-only mode: {type(node).__name__}"
            )

    if allowed_schemas:
        normalized_allowed = {
            s.upper() if dialect == "oracle" else s.lower() for s in allowed_schemas
        }
        for table in root.find_all(exp.Table):
            db_identifier = table.args.get("db")
            if not db_identifier:
                continue
            schema_name = table.db
            if not db_identifier.quoted:
                schema_name = schema_name.upper() if dialect == "oracle" else schema_name.lower()
            if schema_name not in normalized_allowed:
                raise SQLValidationError(
                    f"Access to schema {schema_name!r} is not permitted by allowed_schemas policy"
                )

    return raw


def validate_oracle_identifier(name: str, *, label: str = "identifier") -> str:
    """Validate an unquoted Oracle identifier (schema/table name)."""
    cleaned = name.strip()
    if not _ORACLE_IDENT_RE.match(cleaned):
        raise SQLValidationError(
            f"Invalid Oracle {label} {name!r}: must match ^[A-Za-z][A-Za-z0-9_$#]{{0,127}}$"
        )
    return cleaned.upper()


def validate_postgres_identifier(name: str, *, label: str = "identifier") -> str:
    """Validate an unquoted PostgreSQL identifier (schema/table name)."""
    cleaned = name.strip()
    if not _POSTGRES_IDENT_RE.match(cleaned):
        raise SQLValidationError(
            f"Invalid PostgreSQL {label} {name!r}: must match "
            "^[A-Za-z_][A-Za-z0-9_$]{0,62}$"
        )
    return cleaned.lower()
