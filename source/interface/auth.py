"""Persistent DPAPI-protected authentication, user registration, admin enrollment & revocation."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Optional


class AuthError(PermissionError):
    """Raised on missing, expired, malformed, forged, or revoked credentials."""


class EnrollmentConflictError(RuntimeError):
    """Raised on duplicate user registration or repeated admin enrollment."""


@dataclass(frozen=True)
class Principal:
    user_id: str
    role: str  # "user" | "admin"
    session_id: str
    expires_at: float


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def dpapi_protect(raw_bytes: bytes) -> bytes:
    blob_in = _DATA_BLOB(
        len(raw_bytes), ctypes.cast(ctypes.create_string_buffer(raw_bytes, len(raw_bytes)), ctypes.POINTER(ctypes.c_char))
    )
    blob_out = _DATA_BLOB()
    if not ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(blob_in), "TL_AI_AUTH", None, None, None, 0, ctypes.byref(blob_out)
    ):
        raise OSError("Windows DPAPI CryptProtectData failed")
    res = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    return res


def dpapi_unprotect(enc_bytes: bytes) -> bytes:
    blob_in = _DATA_BLOB(
        len(enc_bytes), ctypes.cast(ctypes.create_string_buffer(enc_bytes, len(enc_bytes)), ctypes.POINTER(ctypes.c_char))
    )
    blob_out = _DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    ):
        raise OSError("Windows DPAPI CryptUnprotectData failed")
    res = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    return res


def _hash_secret(secret_text: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", secret_text.encode("utf-8"), salt, 120_000)


class SessionManager:
    """Manages persistent users, one-time admin enrollment, DPAPI signing keys & token revocation."""

    def __init__(
        self,
        auth_db_path: str = ":memory:",
        signing_key_path: Optional[str] = None,
        signing_secret: Optional[bytes] = None,
        production_mode: bool = False,
        ttl_seconds: int = 3600,
        bootstrap_ttl_seconds: int = 600,
    ) -> None:
        self.production_mode = production_mode
        self.auth_db_path = auth_db_path
        self.signing_key_path = signing_key_path
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()

        if production_mode:
            if not auth_db_path or auth_db_path == ":memory:":
                raise RuntimeError("Production mode forbids in-memory authentication database")
            if not signing_key_path:
                raise RuntimeError("Production mode requires a persistent DPAPI-protected signing_key_path")

        db_existed = auth_db_path != ":memory:" and os.path.exists(auth_db_path)

        if signing_secret is not None:
            if len(signing_secret) < 16:
                raise ValueError("Signing secret too short (< 16 bytes)")
            self._signing_secret = signing_secret
        elif signing_key_path is not None:
            self._signing_secret = self._load_or_init_dpapi_signing_key(signing_key_path, db_existed=db_existed)
        else:
            if production_mode:
                raise RuntimeError("Production mode requires signing_key_path")
            self._signing_secret = secrets.token_bytes(32)

        if auth_db_path != ":memory:":
            os.makedirs(os.path.dirname(auth_db_path), exist_ok=True)
        self._conn = sqlite3.connect(auth_db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admin_account (
                    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                    admin_id TEXT NOT NULL UNIQUE,
                    salt BLOB NOT NULL,
                    pass_hash BLOB NOT NULL,
                    enrolled_ts REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_accounts (
                    user_id TEXT PRIMARY KEY,
                    salt BLOB NOT NULL,
                    pass_hash BLOB NOT NULL,
                    created_ts REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS one_time_bootstrap (
                    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                    dpapi_blob BLOB NOT NULL,
                    expires_ts REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    jti TEXT PRIMARY KEY,
                    expires_ts REAL NOT NULL,
                    revoked_ts REAL NOT NULL
                )
                """
            )

        if not self.is_admin_enrolled():
            existing = self._conn.execute("SELECT 1 FROM one_time_bootstrap WHERE singleton_id = 1").fetchone()
            if existing is None:
                raw_boot = secrets.token_urlsafe(32)
                enc_boot = dpapi_protect(raw_boot.encode("utf-8"))
                with self._conn:
                    self._conn.execute(
                        "INSERT INTO one_time_bootstrap (singleton_id, dpapi_blob, expires_ts, consumed) VALUES (1, ?, ?, 0)",
                        (enc_boot, time.time() + bootstrap_ttl_seconds),
                    )

    @staticmethod
    def _load_or_init_dpapi_signing_key(key_path: str, db_existed: bool) -> bytes:
        if os.path.exists(key_path):
            try:
                with open(key_path, "rb") as f:
                    enc = f.read()
                raw = dpapi_unprotect(enc)
                if len(raw) < 32:
                    raise RuntimeError("Unprotected signing key has invalid length")
                return raw
            except Exception as exc:
                raise RuntimeError(f"Failed to load DPAPI signing key cleanly: {type(exc).__name__}") from exc

        if db_existed:
            # Fail securely: never silently mint a new signing key for an existing auth DB
            raise RuntimeError("Persistent auth database exists but DPAPI signing key is missing")

        os.makedirs(os.path.dirname(key_path), exist_ok=True)
        raw = secrets.token_bytes(32)
        enc = dpapi_protect(raw)
        with open(key_path, "wb") as f:
            f.write(enc)
        return raw

    def close(self) -> None:
        self._conn.close()

    def is_admin_enrolled(self) -> bool:
        return self._conn.execute("SELECT 1 FROM admin_account WHERE singleton_id = 1").fetchone() is not None

    def read_local_bootstrap_secret_for_desktop(self) -> str:
        with self._lock:
            if self.is_admin_enrolled():
                raise EnrollmentConflictError("Bootstrap disabled: administrator already enrolled")
            row = self._conn.execute(
                "SELECT dpapi_blob, expires_ts, consumed FROM one_time_bootstrap WHERE singleton_id = 1"
            ).fetchone()
            if row is None or row["consumed"] != 0:
                raise EnrollmentConflictError("Bootstrap token unavailable or already consumed")
            if time.time() > float(row["expires_ts"]):
                raise AuthError("Bootstrap token expired")
            return dpapi_unprotect(bytes(row["dpapi_blob"])).decode("utf-8")

    def enroll_first_admin(self, admin_id: str, admin_password: str, bootstrap_secret: str) -> str:
        if not admin_id or len(admin_id) > 64 or len(admin_password) < 10:
            raise ValueError("Invalid admin_id or password (< 10 chars)")

        with self._lock:
            if self.is_admin_enrolled():
                raise EnrollmentConflictError("Administrator already enrolled; bootstrap permanently disabled")
            if self._conn.execute("SELECT 1 FROM user_accounts WHERE user_id = ?", (admin_id,)).fetchone() is not None:
                raise EnrollmentConflictError("Identifier already registered as user account")

            row = self._conn.execute(
                "SELECT dpapi_blob, expires_ts, consumed FROM one_time_bootstrap WHERE singleton_id = 1"
            ).fetchone()
            if row is None or row["consumed"] != 0:
                raise EnrollmentConflictError("Bootstrap token already consumed")
            if time.time() > float(row["expires_ts"]):
                raise AuthError("Bootstrap token expired")

            expected_boot = dpapi_unprotect(bytes(row["dpapi_blob"])).decode("utf-8")
            if not hmac.compare_digest(bootstrap_secret, expected_boot):
                raise AuthError("Invalid one-time bootstrap secret")

            salt = secrets.token_bytes(16)
            pw_hash = _hash_secret(admin_password, salt)
            try:
                with self._conn:
                    self._conn.execute("BEGIN IMMEDIATE")
                    self._conn.execute(
                        "INSERT INTO admin_account (singleton_id, admin_id, salt, pass_hash, enrolled_ts) VALUES (1, ?, ?, ?, ?)",
                        (admin_id, salt, pw_hash, time.time()),
                    )
                    self._conn.execute("DELETE FROM one_time_bootstrap WHERE singleton_id = 1")
            except sqlite3.IntegrityError as exc:
                raise EnrollmentConflictError("Concurrent admin enrollment rejected") from exc

            return self._mint_token(admin_id, "admin")

    def authenticate_admin(self, admin_id: str, admin_password: str) -> str:
        row = self._conn.execute(
            "SELECT admin_id, salt, pass_hash FROM admin_account WHERE singleton_id = 1 AND admin_id = ?",
            (admin_id,),
        ).fetchone()
        if row is None:
            raise AuthError("Invalid credentials")
        cand = _hash_secret(admin_password, bytes(row["salt"]))
        if not hmac.compare_digest(cand, bytes(row["pass_hash"])):
            raise AuthError("Invalid credentials")
        return self._mint_token(admin_id, "admin")

    def register_user(self, user_id: str, password: str) -> str:
        """Atomically registers a new least-privilege 'user' account. Rejects existing IDs."""
        if not user_id or len(user_id) > 64 or len(password) < 8:
            raise ValueError("Invalid user_id or password (< 8 chars)")
        with self._lock:
            if self._conn.execute("SELECT 1 FROM admin_account WHERE admin_id = ?", (user_id,)).fetchone() is not None:
                raise EnrollmentConflictError("Account identifier unavailable")
            salt = secrets.token_bytes(16)
            pw_hash = _hash_secret(password, salt)
            try:
                with self._conn:
                    self._conn.execute("BEGIN IMMEDIATE")
                    self._conn.execute(
                        "INSERT INTO user_accounts (user_id, salt, pass_hash, created_ts) VALUES (?, ?, ?, ?)",
                        (user_id, salt, pw_hash, time.time()),
                    )
            except sqlite3.IntegrityError as exc:
                raise EnrollmentConflictError("Account already exists") from exc
            return self._mint_token(user_id, "user")

    def authenticate_user(self, user_id: str, password: str) -> str:
        row = self._conn.execute(
            "SELECT user_id, salt, pass_hash FROM user_accounts WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if row is None:
            raise AuthError("Invalid credentials")
        cand = _hash_secret(password, bytes(row["salt"]))
        if not hmac.compare_digest(cand, bytes(row["pass_hash"])):
            raise AuthError("Invalid credentials")
        return self._mint_token(user_id, "user")

    def _mint_token(self, user_id: str, role: str) -> str:
        if not self._signing_secret:
            raise RuntimeError("Signing key missing")
        payload = {
            "sub": user_id,
            "role": role,
            "jti": secrets.token_hex(12),
            "exp": int(time.time()) + self.ttl_seconds,
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii")
        sig = hmac.new(self._signing_secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{b64}.{sig}"

    def verify_token(self, authorization_header: Optional[str]) -> Principal:
        if not self._signing_secret:
            raise AuthError("Signing key unavailable")
        if not authorization_header or not authorization_header.startswith("Bearer "):
            raise AuthError("Missing or malformed Bearer token")
        token = authorization_header[7:].strip()
        if "." not in token:
            raise AuthError("Malformed token format")
        b64, sig = token.split(".", 1)
        expected_sig = hmac.new(self._signing_secret, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            raise AuthError("Invalid token signature")
        try:
            payload = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")).decode("utf-8"))
        except Exception as exc:
            raise AuthError("Corrupted token payload") from exc

        if int(payload.get("exp", 0)) < int(time.time()):
            raise AuthError("Session token expired")
        jti = str(payload.get("jti", ""))
        rev = self._conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)).fetchone()
        if rev is not None:
            raise AuthError("Session token revoked")

        return Principal(
            user_id=str(payload["sub"]),
            role=str(payload["role"]),
            session_id=jti,
            expires_at=float(payload["exp"]),
        )

    def revoke_token(self, principal: Principal) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO revoked_tokens (jti, expires_ts, revoked_ts) VALUES (?, ?, ?)",
                (principal.session_id, principal.expires_at, time.time()),
            )
