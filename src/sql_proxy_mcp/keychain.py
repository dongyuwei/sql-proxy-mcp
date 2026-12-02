from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
from dataclasses import dataclass

KEYCHAIN_SERVICE = "sql-proxy-mcp"
_PAYLOAD_PREFIX = "b64:"
_PROFILE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SECURITY_BIN = "/usr/bin/security"


class KeychainError(RuntimeError):
    """Raised when reading or writing macOS Keychain credentials fails."""


@dataclass(frozen=True)
class DatabaseCredentials:
    profile: str
    jdbc_url: str
    username: str
    password: str

    def __repr__(self) -> str:
        return f"DatabaseCredentials(profile={self.profile!r}, redacted=True)"


OracleCredentials = DatabaseCredentials


def validate_profile_name(profile: str) -> str:
    if not _PROFILE_RE.match(profile):
        raise ValueError("Profile name must match ^[A-Za-z0-9._-]{1,64}$")
    return profile


def _ensure_macos() -> None:
    if sys.platform != "darwin":
        raise KeychainError("macOS Keychain storage is only supported on macOS (darwin)")


def encode_credentials_payload(jdbc_url: str, username: str, password: str) -> str:
    blob = json.dumps(
        {"jdbc_url": jdbc_url, "username": username, "password": password},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return _PAYLOAD_PREFIX + base64.b64encode(blob).decode("ascii")


def decode_credentials_payload(profile: str, raw: str) -> DatabaseCredentials:
    text = raw.strip()
    if text.startswith(_PAYLOAD_PREFIX):
        try:
            decoded = base64.b64decode(text[len(_PAYLOAD_PREFIX) :]).decode("utf-8")
        except Exception as exc:
            raise KeychainError("Stored Keychain credential payload is corrupted") from exc
    elif re.fullmatch(r"[0-9a-fA-F]+", text) and len(text) % 2 == 0:
        # Fallback if `security -w` returned hex-encoded data
        try:
            unhexed = bytes.fromhex(text).decode("utf-8")
            return decode_credentials_payload(profile, unhexed)
        except Exception as exc:
            raise KeychainError("Stored Keychain hex payload is corrupted") from exc
    else:
        decoded = text

    try:
        data = json.loads(decoded)
    except json.JSONDecodeError as exc:
        raise KeychainError("Stored Keychain credential JSON is invalid") from exc

    jdbc_url = str(data.get("jdbc_url", "")).strip()
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    if not jdbc_url or not username or not password:
        raise KeychainError("Keychain credential bundle is missing jdbc_url, username, or password")

    return DatabaseCredentials(
        profile=profile,
        jdbc_url=jdbc_url,
        username=username,
        password=password,
    )


def save_credentials(
    profile: str,
    jdbc_url: str,
    username: str,
    password: str,
    *,
    service: str = KEYCHAIN_SERVICE,
    trusted_app: str | None = None,
) -> None:
    """Save database credentials to macOS Keychain via `security -i` stdin.

    Secrets never appear in process argv, environment variables, or disk files.
    By default (`trusted_app=None`), passes `-T ""` so NO application (including
    `/usr/bin/security`) is pre-trusted; every read requires user confirmation.
    """
    _ensure_macos()
    validate_profile_name(profile)

    payload_hex = encode_credentials_payload(jdbc_url, username, password).encode("ascii").hex()
    label = f"{service} ({profile})"

    # Delete existing item first so a stale permissive ACL is never preserved.
    delete_credentials(profile, service=service, missing_ok=True)

    trust_flag = f'-T "{trusted_app}"' if trusted_app else '-T ""'
    stdin_cmd = (
        f'add-generic-password -s "{service}" -a "{profile}" '
        f'-l "{label}" -D "Read-Only Database Credentials" '
        f"-X {payload_hex} {trust_flag}\n"
    )

    proc = subprocess.run(
        [_SECURITY_BIN, "-i"],
        input=stdin_cmd,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "unknown keychain error").strip()
        raise KeychainError(f"Failed to save credentials to macOS Keychain: {err}")


def load_credentials(profile: str, *, service: str = KEYCHAIN_SERVICE) -> DatabaseCredentials:
    """Load Oracle credentials from macOS Keychain directly into memory."""
    _ensure_macos()
    validate_profile_name(profile)

    proc = subprocess.run(
        [_SECURITY_BIN, "find-generic-password", "-s", service, "-a", profile, "-w"],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or "").strip()
        if "could not be found" in err.lower():
            raise KeychainError(
                f"No Keychain credentials found for profile {profile!r}. "
                f"Run `sql-proxy-mcp setup --profile {profile}` first."
            )
        if "user interaction is not allowed" in err.lower() or "canceled" in err.lower():
            raise KeychainError(
                "Keychain access was denied or requires interactive user approval."
            )
        raise KeychainError(f"Failed to read macOS Keychain: {err or 'unknown error'}")

    return decode_credentials_payload(profile, proc.stdout)


def delete_credentials(
    profile: str,
    *,
    service: str = KEYCHAIN_SERVICE,
    missing_ok: bool = False,
) -> bool:
    _ensure_macos()
    validate_profile_name(profile)

    proc = subprocess.run(
        [_SECURITY_BIN, "delete-generic-password", "-s", service, "-a", profile],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        if missing_ok:
            return False
        err = (proc.stderr or "").strip()
        raise KeychainError(f"Failed to delete Keychain item: {err or 'unknown error'}")
    return True


def has_credentials(profile: str, *, service: str = KEYCHAIN_SERVICE) -> bool:
    """Check whether a Keychain entry exists without reading the secret payload."""
    _ensure_macos()
    validate_profile_name(profile)

    proc = subprocess.run(
        [_SECURITY_BIN, "find-generic-password", "-s", service, "-a", profile],
        text=True,
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0
