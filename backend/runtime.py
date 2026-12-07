"""Atomic boundary between revisioned configuration and monitor state."""

from dataclasses import dataclass
import threading
from contextlib import contextmanager


@dataclass(frozen=True)
class ApplyResult:
    """Outcome exposed without leaking storage or runtime exception text."""

    applied: bool
    revision: int
    code: str | None = None


class RuntimeCoordinator:
    """Applies scopes atomically and rejects observations from old revisions."""

    def __init__(self, store, admin, config):
        self.store = store
        self.admin = admin
        self._config = config
        self._lock = threading.RLock()
        self._generation = 0

    def snapshot(self):
        with self._lock:
            return {"applied_revision": self._config.revision, "generation": self._generation,
                    "scopes": [scope.public_dict() for scope in self._config.scopes]}

    def config(self):
        """Returns the immutable runtime used to validate dispatched jobs."""
        with self._lock:
            return self._config

    @contextmanager
    def configuration_transaction(self):
        """Serialize read/merge/persist/apply across concurrent admin requests."""
        with self._lock:
            yield self._config

    def apply(self, revision, config):
        """Reconciles operational scopes before making a revision visible."""
        with self._lock:
            previous = self._config
            operational_applied = False
            try:
                self.store.apply_scopes(config.scopes, revision)
                operational_applied = True
                self.admin.mark_config_applied(revision)
                self._config = config
                self._generation += 1
                return ApplyResult(True, revision)
            except (ValueError, OSError):
                if operational_applied:
                    try:
                        self.store.apply_scopes(previous.scopes, previous.revision)
                    except Exception:
                        return ApplyResult(False, revision, "rollback")
                self.admin.mark_config_failed(revision, "invalid")
                return ApplyResult(False, revision, "invalid")
            except Exception:
                if operational_applied:
                    try:
                        self.store.apply_scopes(previous.scopes, previous.revision)
                    except Exception:
                        return ApplyResult(False, revision, "rollback")
                self.admin.mark_config_failed(revision, "runtime")
                return ApplyResult(False, revision, "runtime")

    def accept_result(self, job):
        """Accepts only jobs targeting an enabled scope in the active revision."""
        with self._lock:
            if getattr(job, "config_revision", None) != self._config.revision:
                return False
            enabled = any(
                scope.id == getattr(job, "scope_id", None) and scope.enabled
                for scope in self._config.scopes
            )
            if not enabled:
                return False
            host_id = getattr(job, "host_id", None)
            if host_id is None:
                return True
            return self.store.assignment_is_current(
                getattr(job, "scope_id", None), host_id, getattr(job, "ip", None),
                getattr(job, "assignment_version", None),
            )
