from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

import oracledb


@dataclass(frozen=True)
class ParsedOracleTarget:
    dsn: str
    sensitive_tokens: tuple[str, ...]
    embedded_username: str | None = None
    embedded_password: str | None = None

    def __repr__(self) -> str:
        return "ParsedOracleTarget(<redacted>)"


@dataclass(frozen=True)
class ParsedPostgresTarget:
    dsn: str
    database: str
    sensitive_tokens: tuple[str, ...]
    embedded_username: str | None = None
    embedded_password: str | None = None

    def __repr__(self) -> str:
        return "ParsedPostgresTarget(<redacted>)"


_JDBC_PREFIX_RE = re.compile(
    r"^jdbc:oracle:(?:thin|oci8?):(?:([^/@:]+)(?:/([^@]*))?)?@(.*)$",
    re.IGNORECASE | re.DOTALL,
)
_SCHEME_RE = re.compile(r"^(tcps?)://(.*)$", re.IGNORECASE)
_HOST_PORT_SLASH_RE = re.compile(r"^(\[[^\]]+\]|[^:/?#]+)(?::(\d+))?/([^?#]+)$")
_HOST_PORT_SID_RE = re.compile(r"^(\[[^\]]+\]|[^:/?#]+):(\d+):([^:/?#]+)$")
_TNS_TOKEN_RE = re.compile(
    r"\(\s*(?:HOST|PORT|SERVICE_NAME|SID)\s*=\s*([^)\s]+)\s*\)",
    re.IGNORECASE,
)


def parse_oracle_jdbc(jdbc_url: str) -> ParsedOracleTarget:
    raw = jdbc_url.strip()
    if not raw:
        raise ValueError("JDBC URL must not be empty")

    embedded_user: str | None = None
    embedded_pass: str | None = None
    target = raw

    match = _JDBC_PREFIX_RE.match(raw)
    if match:
        if match.group(1):
            embedded_user = unquote(match.group(1))
        if match.group(2) is not None:
            embedded_pass = unquote(match.group(2))
        target = match.group(3).strip()

    sensitive: list[str] = [raw, target]
    if embedded_user:
        sensitive.append(embedded_user)
    if embedded_pass:
        sensitive.append(embedded_pass)

    if target.startswith("("):
        for token in _TNS_TOKEN_RE.findall(target):
            sensitive.append(token)
        return ParsedOracleTarget(
            dsn=target,
            sensitive_tokens=_dedup_tokens(sensitive),
            embedded_username=embedded_user,
            embedded_password=embedded_pass,
        )

    protocol = "tcp"
    scheme_match = _SCHEME_RE.match(target)
    if scheme_match:
        protocol = scheme_match.group(1).lower()
        remainder = scheme_match.group(2)
    elif target.startswith("//"):
        remainder = target[2:]
    else:
        remainder = target

    # Strip JDBC query parameters (e.g. ?oracle.net.CONNECT_TIMEOUT=5000)
    remainder_no_query = remainder.split("?", 1)[0].strip()

    slash_match = _HOST_PORT_SLASH_RE.match(remainder_no_query)
    if slash_match:
        host = slash_match.group(1).strip("[]")
        port = int(slash_match.group(2) or 1521)
        service_name = slash_match.group(3).strip()
        sensitive.extend([host, str(port), service_name])
        if protocol == "tcps":
            dsn = (
                f"(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST={host})(PORT={port}))"
                f"(CONNECT_DATA=(SERVICE_NAME={service_name})))"
            )
        else:
            dsn = oracledb.makedsn(host, port, service_name=service_name)
        return ParsedOracleTarget(
            dsn=dsn,
            sensitive_tokens=_dedup_tokens(sensitive),
            embedded_username=embedded_user,
            embedded_password=embedded_pass,
        )

    sid_match = _HOST_PORT_SID_RE.match(remainder_no_query)
    if sid_match:
        host = sid_match.group(1).strip("[]")
        port = int(sid_match.group(2))
        sid = sid_match.group(3).strip()
        sensitive.extend([host, str(port), sid])
        if protocol == "tcps":
            dsn = (
                f"(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST={host})(PORT={port}))"
                f"(CONNECT_DATA=(SID={sid})))"
            )
        else:
            dsn = oracledb.makedsn(host, port, sid=sid)
        return ParsedOracleTarget(
            dsn=dsn,
            sensitive_tokens=_dedup_tokens(sensitive),
            embedded_username=embedded_user,
            embedded_password=embedded_pass,
        )

    raise ValueError(
        "Unsupported Oracle JDBC URL format. Expected one of: "
        "jdbc:oracle:thin:@//host:1521/service, jdbc:oracle:thin:@host:1521:SID, "
        "or jdbc:oracle:thin:@(DESCRIPTION=...)."
    )


def detect_database(jdbc_url: str) -> str:
    raw = jdbc_url.strip().lower()
    if raw.startswith("jdbc:oracle:"):
        return "oracle"
    if raw.startswith("jdbc:postgresql:"):
        return "postgres"
    raise ValueError("JDBC URL must start with jdbc:oracle: or jdbc:postgresql:")


def parse_postgres_jdbc(jdbc_url: str) -> ParsedPostgresTarget:
    raw = jdbc_url.strip()
    match = re.match(r"^jdbc:postgresql:(.*)$", raw, re.IGNORECASE | re.DOTALL)
    if not match:
        raise ValueError("PostgreSQL JDBC URL must start with jdbc:postgresql:")

    target = match.group(1).strip()
    if not target:
        raise ValueError("PostgreSQL JDBC URL must include a database name")
    uri = "postgresql:" + target if target.startswith("//") else "postgresql:///" + target

    try:
        parts = urlsplit(uri)
        embedded_user = unquote(parts.username) if parts.username else None
        embedded_pass = unquote(parts.password) if parts.password is not None else None
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"Invalid PostgreSQL JDBC URL: {exc}") from None

    database = unquote(parts.path.lstrip("/"))
    if not database or "/" in database:
        raise ValueError("PostgreSQL JDBC URL must include exactly one database name")

    query_items = parse_qsl(parts.query, keep_blank_values=True)
    connection_items: list[tuple[str, str]] = []
    for key, value in query_items:
        lowered = key.lower()
        if lowered == "user":
            if not embedded_user:
                embedded_user = value
        elif lowered == "password":
            if embedded_pass is None:
                embedded_pass = value
        else:
            connection_items.append((key, value))

    host_port = parts.netloc.rsplit("@", 1)[-1]
    query = urlencode(connection_items)
    dsn = f"postgresql://{host_port}{parts.path}" + (f"?{query}" if query else "")
    sensitive = [raw, target, database]
    if host:
        sensitive.append(host)
    if port:
        sensitive.append(str(port))
    if embedded_user:
        sensitive.append(embedded_user)
    if embedded_pass:
        sensitive.append(embedded_pass)

    return ParsedPostgresTarget(
        dsn=dsn,
        database=database,
        sensitive_tokens=_dedup_tokens(sensitive),
        embedded_username=embedded_user,
        embedded_password=embedded_pass,
    )


def _dedup_tokens(tokens: list[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    # Scrub longer strings first to avoid partial replacements leaving fragments
    for tok in sorted((t for t in tokens if t and len(t) >= 2), key=len, reverse=True):
        if tok not in seen:
            seen.add(tok)
            ordered.append(tok)
    return tuple(ordered)
