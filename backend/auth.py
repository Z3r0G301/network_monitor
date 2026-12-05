"""Sesiones administrativas efímeras para la interfaz local HTTPS."""

import secrets
import sqlite3
import threading
import time
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit


class AuthManager:
    COOKIE_NAME = "__Host-soc_session"
    MAX_SESSIONS = 32
    MAX_REMOTES = 1024
    IDLE_SECONDS = 1800
    ABSOLUTE_SECONDS = 28800

    def __init__(self, admin_store, origin):
        self.origin = self.normalize_origin(origin)
        self.admin_store = admin_store
        self.sessions = {}
        self.failures = {}
        self.lock = threading.RLock()
        self._verify_slot = threading.BoundedSemaphore(1)

    @staticmethod
    def normalize_origin(origin):
        """Canonical browser origin, independent of bind and forwarded headers."""
        parsed = urlsplit(origin)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("se requiere un origen público HTTPS explícito")
        hostname = parsed.hostname.lower()
        if hostname in ("0.0.0.0", "::") or not hostname.isascii():
            raise ValueError("origen público no válido")
        host = f"[{hostname}]" if ":" in hostname else hostname
        port = parsed.port
        return f"https://{host}" + (f":{port}" if port and port != 443 else "")

    def _cleanup(self, now):
        for token, session in list(self.sessions.items()):
            if now - session["last_seen"] >= self.IDLE_SECONDS or now - session["created"] >= self.ABSOLUTE_SECONDS:
                self.sessions.pop(token, None)
        for remote, attempts in list(self.failures.items()):
            remaining = [stamp for stamp in attempts if now - stamp < 300]
            if remaining:
                self.failures[remote] = remaining
            else:
                self.failures.pop(remote, None)

    def origin_ok(self, headers):
        return headers.get("Origin") == self.origin

    def host_ok(self, headers):
        return headers.get("Host", "").lower() == urlsplit(self.origin).netloc.lower()

    def login(self, username, password, remote):
        now = time.monotonic()
        with self.lock:
            self._cleanup(now)
            attempts = self.failures.get(remote, [])
            if len(attempts) >= 5:
                return None, "rate"
            if remote not in self.failures and len(self.failures) >= self.MAX_REMOTES:
                self.failures.pop(next(iter(self.failures)))
            self.failures[remote] = attempts + [now]
        if not self._verify_slot.acquire(blocking=False):
            return None, "rate"
        try:
            # Bound expensive work without holding session or SQLite locks.
            user = self.admin_store.verify_admin(username, password)
            if not user:
                self.admin_store.record_audit("anonymous", "admin_login_failed", {})
                return None, "invalid"
            identity = self.admin_store.admin_identity(user["user_id"])
            if not identity or identity["credential_generation"] != user["credential_generation"]:
                return None, "invalid"
            self.admin_store.record_audit(user["username"], "admin_login", {})
            token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            now = time.monotonic()
            with self.lock:
                self._cleanup(now)
                while len(self.sessions) >= self.MAX_SESSIONS:
                    self.sessions.pop(next(iter(self.sessions)))
                self.failures.pop(remote, None)
                self.sessions[token] = {**identity, "csrf": csrf, "created": now, "last_seen": now, "generation": user["credential_generation"]}
            return (token, csrf), None
        except (sqlite3.Error, ValueError, TypeError, OSError):
            return None, "unavailable"
        finally:
            self._verify_slot.release()

    def _cookie_token(self, headers):
        try:
            cookie = SimpleCookie()
            cookie.load(headers.get("Cookie", ""))
            morsel = cookie.get(self.COOKIE_NAME)
            return morsel.value if morsel else None
        except CookieError:
            return None

    def session(self, headers, touch=False):
        token = self._cookie_token(headers)
        if not token:
            return None
        with self.lock:
            self._cleanup(time.monotonic())
            current = self.sessions.get(token)
            if not current:
                return None
            snapshot = dict(current)
        try:
            identity = self.admin_store.admin_identity(snapshot["user_id"])
        except (sqlite3.Error, ValueError, TypeError, OSError):
            identity = None
        with self.lock:
            self._cleanup(time.monotonic())
            current = self.sessions.get(token)
            if not identity or identity["credential_generation"] != snapshot["generation"]:
                self.sessions.pop(token, None)
                return None
            if not current:
                return None
            if touch:
                current["last_seen"] = time.monotonic()
            return token, dict(current)

    def csrf_ok(self, headers, session):
        token = headers.get("X-CSRF-Token", "")
        return isinstance(token, str) and token.isascii() and secrets.compare_digest(token, session["csrf"])

    def revoke(self, headers):
        with self.lock:
            return self.sessions.pop(self._cookie_token(headers), None)

    def logout(self, headers):
        current = self.revoke(headers)
        if current:
            try:
                self.admin_store.record_audit(current["username"], "admin_logout", {})
            except sqlite3.Error:
                pass
        return current
