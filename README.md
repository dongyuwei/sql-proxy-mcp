# sql-proxy-mcp

A persistent, local **read-only Oracle/PostgreSQL MCP server** (Streamable HTTP / SSE)
for coding agents such as ZCode. The database JDBC URL, username, and password live
**only in macOS Keychain** — they never appear in environment variables, command lines,
config files, logs, or the model's context.

## Architecture

```
ZCode (MCP client, Bearer token)
   │  http://127.0.0.1:8787/mcp
   ▼
sql-proxy-mcp (persistent local server)
   ├─ Bearer auth (SHA-256 hash stored on disk; token never stored)
   ├─ DNS-rebinding protection (loopback Host/Origin allowlist)
   ├─ sqlglot AST read-only validator (Oracle/PostgreSQL SELECT only, single statement)
   ├─ SET TRANSACTION READ ONLY + rollback on release (database transaction layer)
   ├─ Row cap (default 200, hard 1000) + query timeout (default 15s)
   ├─ Column masking (password/token/secret/ssn/... → ***REDACTED***)
   ├─ Error sanitizer (host/port/service/user/password scrubbed, ORA code kept)
   └─ Audit log (~/.local/state/sql-proxy-mcp/audit.jsonl)
   ▼
Oracle DB (thin mode) or PostgreSQL DB (psycopg)
```

Credentials are loaded once at server startup via `/usr/bin/security` (using `security -i`
stdin mode, so secrets never appear in `argv`), held in the server process memory, and the
Keychain item is created with `-T ""` — **no application is pre-trusted**, so every read
(including by other processes or the agent itself) triggers a macOS confirmation prompt.

## Install & set up

Requires macOS + Python 3.11+ (uv manages the venv automatically).

```bash
cd sql-proxy-mcp
uv sync

# Interactive: prompts for JDBC URL / username / password (all hidden input)
uv run sql-proxy-mcp setup --profile prod \
  --port 8787 \
  --default-schema APP \
  --allowed-schemas APP,REPORT

# Verify connectivity (triggers one Keychain approval prompt)
uv run sql-proxy-mcp test --profile prod
```

`setup` prints a ready-to-paste ZCode MCP snippet including the generated Bearer token.
**Copy the token immediately** — only its SHA-256 hash is stored on disk.

The database type is detected from the JDBC URL. Supported forms:

**Oracle**

- `jdbc:oracle:thin:@//host:1521/service`
- `jdbc:oracle:thin:@host:1521:SID`
- `jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=...)(CONNECT_DATA=...))`
- `tcps://host:2484/service` for TLS

**PostgreSQL**

- `jdbc:postgresql://host:5432/database`
- `jdbc:postgresql://host:5432/database?sslmode=verify-full&sslrootcert=/path/ca.crt`
- `jdbc:postgresql:database` for a local Unix-socket connection

Embedded `user/pass@` and PostgreSQL `user`/`password` query parameters are extracted
into Keychain and removed from the driver connection URI. Other PostgreSQL query
parameters use libpq names; use `sslmode=verify-full` with `sslrootcert` for verified
TLS on remote databases.

## Run the server

```bash
# Foreground
uv run sql-proxy-mcp serve --profile prod

# Or keep it running in the background across logins (launchd)
# See "launchd autostart" below.
```

Startup reads Keychain once (one Touch ID / password approval), builds the configured
Oracle or PostgreSQL pool, and stays resident — subsequent ZCode sessions connect over
HTTP with no prompts.

## Keychain preparation & ACL management

No manual pre-configuration is required for the default path — `setup` creates the
Keychain item itself with the strict `-T ""` ACL. What you need is a few one-time checks
and prompt-handling rules:

**Prerequisites**

```bash
security default-keychain   # should print ~/Library/Keychains/login.keychain-db
```

The login keychain must exist and unlock at login (macOS default). Items created by this
tool are never marked for iCloud Keychain sync, so secrets stay on this machine.

**The access prompt (expected, by design)**

The first `serve` / `test` shows *"security wants to access the password for
sql-proxy-mcp (prod) in your keychain"* — click **Allow**. This appears once per server
start because no application is permanently trusted. **Never click "Always Allow"**: that
would whitelist `/usr/bin/security` itself, letting any local process (including coding
agents) print the secret with a one-liner.

Metadata operations (`has_credentials`, `delete-creds`) do not read the secret and never
prompt.

**Verify the ACL**

Keychain Access.app → login → double-click `sql-proxy-mcp (prod)` → *Access Control* tab:
no trusted applications should be listed. If `security`, `Terminal`, or `python3` appears
there, re-create the item.

**Recover from an accidental "Always Allow"**

```bash
uv run sql-proxy-mcp delete-creds --profile prod
uv run sql-proxy-mcp setup --profile prod
```

Delete + re-create resets the ACL (or remove the app in the *Access Control* tab).

**GUI alternative (Keychain Access.app)**

File → New Password Item: Keychain Item Name `sql-proxy-mcp`, Account Name `<profile>`,
and paste the credential bundle as the password:

```json
{"jdbc_url":"jdbc:oracle:thin:@//host:1521/SVC","username":"RO","password":"..."}
```

The loader accepts plain JSON (base64 is what `setup` writes). GUI-created items trust
only Keychain Access by default, so `security -w` reads still prompt — which is what we
want.

**Locked keychain / non-interactive contexts**

If the keychain is locked (e.g., a boot-time launchd start before login) the read fails
rather than silently exposing data; start the server once from a logged-in Terminal and
approve the dialog. launchd agents run in your GUI session, so the Allow dialog appears on
each (re)start.

## Connect ZCode

Merge into `~/.zcode/cli/config.json` (or get the exact snippet via
`uv run sql-proxy-mcp zcode-config --profile prod`):

```json
{
  "mcp": {
    "servers": {
      "oracle-prod": {
        "type": "http",
        "url": "http://127.0.0.1:8787/mcp",
        "headers": {
          "Authorization": "Bearer spmcp_xxxxxxxxxxxxxxxx"
        }
      }
    }
  }
}
```

Restart the ZCode session; the server appears under Settings → MCP and exposes five
read-only tools: `list_schemas`, `list_tables`, `describe_table`, `sample_rows`,
`query_readonly`.

## MCP tools

| Tool | Description |
| --- | --- |
| `list_schemas` | Accessible schemas (database system schemas filtered out by default) |
| `list_tables` | Tables/views with row estimates and comments; `name_pattern` LIKE filter |
| `describe_table` | Columns, types, nullability, comments, PK/UK constraints, indexes |
| `sample_rows` | Small table sample (default 20 rows) |
| `query_readonly` | Single SELECT / WITH…SELECT, AST-validated, row-capped, read-only txn |

## Security model

- **Credential isolation** — JDBC/user/password exist only in macOS Keychain and server
  memory. Never in env vars, argv, disk config, logs, or model context.
- **Keychain ACL** — items are created with `-T ""` (no pre-trusted apps). `/usr/bin/security`
  and any interpreter attempting to read the item trigger a user-approval dialog, so an
  agent cannot silently exfiltrate credentials. Do **not** click "Always Allow" for
  `security` or `python3` on these items.
- **Loopback only** — the server refuses to bind to non-loopback hosts.
- **Transport protection** — DNS-rebinding Host/Origin checks; loopback origins plus the
  `vscode-file://vscode-app` scheme that editor MCP clients send. Non-HTTP schemes cannot be
  forged by a remote web page, so this stays closed to cross-site requests.
- **Bearer auth** — random 256-bit token; only its SHA-256 hash is persisted. Rotate with
  `uv run sql-proxy-mcp rotate-token --profile prod`.
- **Read-only, defense in depth** — sqlglot AST validation (single SELECT, no DML/DDL/
  locking reads/`INTO`/`Command` nodes) **and** `SET TRANSACTION READ ONLY` + rollback on
  every connection. PostgreSQL connections also set `default_transaction_read_only=on`
  and a server-side `statement_timeout`. These controls complement, rather than replace,
  a dedicated least-privilege database role.
- **Schema allowlist** — `allowed_schemas` blocks explicitly qualified cross-schema queries
  (`APP.ORDERS` ok, `HR.SALARIES` rejected) and restricts metadata listings. Set
  `default_schema` and enforce object privileges in the database as well: unqualified
  names, synonyms/views, and database functions can resolve objects outside this AST check.
- **Row/cell caps** — default 200 rows (hard max 1000), 2000 chars per cell, query timeout
  15s. Protects both the context window and the production DB.
- **Column masking** — column names containing password/token/secret/key/ssn/id_card/
  credit_card/bank_account return `***REDACTED***` (configurable via `mask_columns`).
  This is output hygiene, not an access-control boundary: aliases and expressions can
  change column names, so sensitive data should be protected by database privileges or views.
- **Error sanitization** — host, port, service name, username, and password are scrubbed
  from all error messages before they reach the model; ORA/DPY error codes are preserved.
- **Audit trail** — every tool call (SQL, duration, row count, status) is appended to
  `~/.local/state/sql-proxy-mcp/audit.jsonl` with `0600` permissions. Raw SQL is retained
  (up to 1000 characters), so clients must not put passwords or other secrets in literals.

### Recommendations beyond this tool

- Use a dedicated **least-privilege account**: Oracle `CREATE SESSION` + required `SELECT`
  grants only; PostgreSQL `CONNECT`, schema `USAGE`, and required `SELECT` grants only.
  Set PostgreSQL `default_transaction_read_only=on` on the role as an additional safeguard.
- Avoid granting execution on functions/extensions with external side effects; SQL AST
  validation and a read-only transaction cannot make every extension or external call safe.
- Prefer an **Active Data Guard standby / PostgreSQL read replica** for analytics workloads.
- Expose sensitive columns through **masking views** at the DB level when possible.
- Keep Bearer authentication enabled; `--no-token` and `serve --no-auth` weaken the local
  security boundary and should not be used for normal operation.

## CLI reference

| Command | Purpose |
| --- | --- |
| `setup` | Store credentials in Keychain, write profile config, print ZCode snippet |
| `serve` | Start the persistent HTTP/SSE MCP server |
| `test` | Verify Keychain credentials and Oracle/PostgreSQL connectivity |
| `rotate-token` | Regenerate the MCP Bearer token |
| `delete-creds` | Remove the Keychain item |
| `zcode-config` | Print the canonical `~/.zcode/cli/config.json` snippet |

All commands accept `--profile <name>` (default `default`); multiple Oracle and PostgreSQL
targets can be registered as separate profiles with separate ports.

## launchd autostart (optional)

```bash
cat > ~/Library/LaunchAgents/com.sql-proxy-mcp.prod.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.sql-proxy-mcp.prod</string>
  <key>ProgramArguments</key><array>
    <string>$HOME/code/work/d2d/sql-proxy-mcp/.venv/bin/sql-proxy-mcp</string>
    <string>serve</string><string>--profile</string><string>prod</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$HOME/.local/state/sql-proxy-mcp/serve.log</string>
  <key>StandardErrorPath</key><string>$HOME/.local/state/sql-proxy-mcp/serve.log</string>
</dict></plist>
PLIST
# Replace $HOME paths literally, then:
launchctl load ~/Library/LaunchAgents/com.sql-proxy-mcp.prod.plist
```

Note: launchd-started processes run in your GUI session; macOS shows the Keychain Allow
dialog on each server (re)start — approve it there (never "Always Allow").

## Development

```bash
uv sync                       # install deps
uv run pytest                 # 67 tests: unit + live HTTP MCP end-to-end
```

Test coverage includes: Oracle/PostgreSQL JDBC parsing and credential removal, AST
read-only validation (DML/DDL, data-modifying CTEs, locking reads, schema allowlist),
PostgreSQL read-only pool behavior, error sanitization, cell serialization/masking,
config file permissions, Keychain stdin `-T ""` behavior, and a full live-server HTTP
test (401 without token, Host-header rebinding rejection, tools/list, allowed SELECT,
blocked DELETE, audit log entries).
