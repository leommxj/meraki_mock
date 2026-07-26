#!/usr/bin/env python3
"""Single-user web authentication for the mock cloud.

Design goals: simple, stdlib-only, secure by default.
- Passwords: PBKDF2-HMAC-SHA256, stored as pbkdf2$iter$salt_b64$hash_b64.
  Plaintext passwords from the config file are hashed in memory at
  startup; only the hash is kept.
- Sessions: random 256-bit tokens in an HttpOnly + SameSite=Lax cookie,
  kept server-side in memory with a 12 h sliding expiry. Restart logs
  everyone out.
- Login rate limiting: per client IP, 5 failures lock for 60 s.
"""

import base64
import hashlib
import hmac
import os
import secrets
import threading
import time

ITERATIONS = 200_000
SESSION_TTL = 12 * 3600
COOKIE_NAME = "mock_session"


def hash_password(password: str, iterations: int = ITERATIONS) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"))


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iter_s, salt_b64, hash_b64 = stored.split("$")
        if scheme != "pbkdf2":
            return False
        salt = base64.b64decode(salt_b64)
        want = base64.b64decode(hash_b64)
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(iter_s))
        return hmac.compare_digest(dk, want)
    except (ValueError, TypeError):
        return False


def _const_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


class AuthManager:
    """Holds the single user's credentials + active sessions."""

    def __init__(self, username: str, password: str = "",
                 password_hash: str = ""):
        if not username:
            raise ValueError("username required")
        if not password_hash:
            if not password:
                raise ValueError("password or password_hash required")
            password_hash = hash_password(password)
        self._username = username
        self._hash = password_hash
        self._lock = threading.Lock()
        self._sessions = {}  # token -> expiry (epoch)

    # -- credentials ------------------------------------------------------

    def check(self, username: str, password: str) -> bool:
        user_ok = _const_eq(username or "", self._username)
        return user_ok and verify_password(password or "", self._hash)

    @property
    def username(self):
        return self._username

    # -- sessions ---------------------------------------------------------

    def create_session(self) -> str:
        token = secrets.token_hex(32)
        with self._lock:
            self._sessions[token] = time.time() + SESSION_TTL
        return token

    def validate(self, token: str) -> bool:
        if not token:
            return False
        now = time.time()
        with self._lock:
            exp = self._sessions.get(token)
            if exp is None:
                return False
            if exp < now:
                del self._sessions[token]
                return False
            # sliding expiry
            self._sessions[token] = now + SESSION_TTL
            return True

    def revoke(self, token: str):
        with self._lock:
            self._sessions.pop(token, None)

    # -- cookie helpers ---------------------------------------------------

    def session_cookie(self, token: str, secure: bool = False) -> str:
        parts = [f"{COOKIE_NAME}={token}", "Path=/", "HttpOnly",
                 "SameSite=Lax", f"Max-Age={SESSION_TTL}"]
        if secure:
            parts.append("Secure")
        return "; ".join(parts)

    @staticmethod
    def clear_cookie() -> str:
        return f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"

    @staticmethod
    def token_from_cookie(header: str) -> str:
        for part in (header or "").split(";"):
            part = part.strip()
            if part.startswith(COOKIE_NAME + "="):
                return part[len(COOKIE_NAME) + 1:]
        return ""


class LoginRateLimiter:
    """Per-IP login failure lockout (in-memory)."""

    def __init__(self, max_fails: int = 5, lock_seconds: float = 60.0):
        self.max_fails = max_fails
        self.lock_seconds = lock_seconds
        self._lock = threading.Lock()
        self._state = {}  # ip -> [fails, locked_until]

    def allow(self, ip: str) -> bool:
        with self._lock:
            fails, until = self._state.get(ip, (0, 0.0))
            return until <= time.time()

    def locked_for(self, ip: str) -> float:
        with self._lock:
            _, until = self._state.get(ip, (0, 0.0))
            return max(0.0, until - time.time())

    def record_fail(self, ip: str):
        with self._lock:
            fails, _ = self._state.get(ip, (0, 0.0))
            fails += 1
            until = 0.0
            if fails >= self.max_fails:
                until = time.time() + self.lock_seconds
                fails = 0
            self._state[ip] = (fails, until)

    def record_success(self, ip: str):
        with self._lock:
            self._state.pop(ip, None)
