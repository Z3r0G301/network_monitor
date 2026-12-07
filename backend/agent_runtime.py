"""Standalone enrolled-agent bootstrap, lease and polling loop."""

import getpass
import logging
import os
from collections import deque
import socket
import threading
import time
import warnings
from pathlib import Path

from .agent_client import AgentClient, AgentState
from .agent_protocol import parse_invitation_token
from .config import MonitorConfig, RuntimeConfig
from .service import MonitorService
from .store import HostStore


class ProbeLease:
    """Monotonic 15-second authorization window renewed by server control."""

    def __init__(self):
        self._deadline = 0.0
        self._lock = threading.Lock()
        self._capacity_check = None

    def set_capacity_check(self, check):
        with self._lock:
            self._capacity_check = check

    def renew(self, seconds):
        with self._lock:
            self._deadline = time.monotonic() + max(0.0, min(float(seconds), 15.0))

    def valid(self):
        with self._lock:
            if time.monotonic() >= self._deadline:
                return False
            check = self._capacity_check
        return check is None or bool(check())

    def revoke(self):
        with self._lock:
            self._deadline = 0.0


class AgentCoordinator:
    """Apply only the configuration received for this enrolled identity."""

    def __init__(self, store, agent_id, config):
        self.store, self.agent_id, self._config = store, agent_id, config
        self.lock = threading.RLock()

    def config(self):
        with self.lock:
            return self._config

    def apply(self, config):
        with self.lock:
            if any(scope.collector_id != self.agent_id for scope in config.scopes):
                raise ValueError("server returned a scope for another agent")
            self.store.apply_scopes(config.scopes, config.revision)
            self._config = config

    def accept_result(self, job):
        with self.lock:
            if job.config_revision != self._config.revision:
                return False
            if not any(scope.id == job.scope_id and scope.enabled for scope in self._config.scopes):
                return False
            if job.host_id is None:
                return True
            return self.store.assignment_is_current(job.scope_id, job.host_id, job.ip, job.assignment_version)


def _new_enrollment(state_path, server_url):
    """Collect endpoint and invitation without exposing the invitation in argv."""
    if not server_url:
        server_url = input("URL HTTPS del servidor (por ejemplo https://192.168.0.10:8443): ").strip()
    try:
        # Never fall back to a visible prompt: invitation tokens are bearer secrets.
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            token = getpass.getpass("Token de invitación: ").strip()
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt) as error:
        raise RuntimeError("No se pudo leer el token sin eco; enrolamiento cancelado") from error
    parsed = parse_invitation_token(token)
    state = AgentState.create(state_path, server_url, parsed["cert_fingerprint"], token=token)
    name = input(f"Nombre de este agente [{socket.gethostname()}]: ").strip() or socket.gethostname()
    client = AgentClient(server_url, parsed["cert_fingerprint"])
    client.enroll(state, name)
    return state


class AgentRuntime:
    """Runs a remote collector only while its authenticated server lease lives."""

    def __init__(self, state, control_interval=5.0):
        self.state = state
        self.client = AgentClient(state.data["server_url"], state.data["fingerprint"])
        self.control_interval = control_interval
        self.stop_event = threading.Event()
        self.telemetry_lock=threading.Lock()
        self.telemetry=deque(maxlen=4096)
        self.lease = ProbeLease()
        self.lease.set_capacity_check(self.state.can_probe)
        self.store = HostStore(state.path.parent / "hosts.sqlite3")
        self.initial = RuntimeConfig(1, (), 48, 900)
        self.store.apply_scopes((), 1)
        self.coordinator = AgentCoordinator(self.store, state.data["agent_id"], self.initial)
        self.monitor = MonitorService(self.store, MonitorConfig(), agent_id=state.data["agent_id"],
            lease=self.lease, observation_sink=self.state.enqueue_observation,
            telemetry_sink=self._queue_telemetry)
        self.monitor.apply_runtime(self.initial)
        self.scheduler_thread = threading.Thread(target=self.monitor.run_runtime_forever,
            args=(self.coordinator,), daemon=True, name="remote-agent-scanner")
        self.telemetry_thread=threading.Thread(target=self._telemetry_forever,daemon=True,name="remote-agent-telemetry")

    def _queue_telemetry(self,event):
        event=dict(event)
        event["client_event_id"]=f"{self.state.data['boot_id']}:{event.get('probe_id')}:{event.get('type')}"
        with self.telemetry_lock:
            self.telemetry.append(event)

    def _telemetry_forever(self):
        while not self.stop_event.is_set():
            self.stop_event.wait(0.1)
            if not self.lease.valid():
                continue
            with self.telemetry_lock:
                batch=[self.telemetry.popleft() for _ in range(min(100,len(self.telemetry)))]
            if not batch:
                continue
            try:
                revision=self.coordinator.config().revision
                self.client.send_telemetry(self.state,revision,batch)
            except Exception as error:
                with self.telemetry_lock:
                    for event in reversed(batch):
                        self.telemetry.appendleft(event)
                logging.getLogger(__name__).debug("Probe telemetry delayed (%s)",type(error).__name__)
                self.stop_event.wait(0.5)

    def _control_once(self):
        current = self.coordinator.config()
        status = self.monitor.status_snapshot().get("scan_status", "IDLE")
        report = status if status in {"HEALTHY", "SCANNING", "STARTING", "IDLE", "ERROR"} else "IDLE"
        response = self.client.control(self.state, current.revision if current.revision > 0 else 1, report)
        config = RuntimeConfig.from_snapshot(response["config"])
        if any(scope.collector_id != self.state.data["agent_id"] for scope in config.scopes):
            self.lease.revoke()
            raise ValueError("server returned configuration owned by another agent")
        if config.revision != current.revision or config.public_snapshot() != current.public_snapshot():
            self.coordinator.apply(config)
            self.monitor.apply_runtime(config)
        self.state.data["config"] = config.public_snapshot()
        self.state.save()
        self.lease.renew(response["lease_seconds"])
        self.client.flush_outbox(self.state, config.revision)

    def run_forever(self):
        self.scheduler_thread.start()
        self.telemetry_thread.start()
        try:
            while not self.stop_event.is_set():
                started = time.monotonic()
                try:
                    self._control_once()
                except Exception as error:
                    self.lease.revoke() if "pin" in str(error).lower() or "revoked" in str(error).lower() else None
                    logging.getLogger(__name__).warning("Agent control unavailable (%s)", type(error).__name__)
                self.stop_event.wait(max(0.0, self.control_interval - (time.monotonic() - started)))
        except KeyboardInterrupt:
            pass
        finally:
            self.lease.revoke()
            self.monitor.stop()
            self.telemetry_thread.join(timeout=2)
            self.scheduler_thread.join(timeout=3)
            self.store.close()


def run_agent(state_path, server_url=None, enroll=False, reset_enrollment=False):
    """Load or create private enrollment state and start the standalone agent."""
    path = Path(state_path).expanduser()
    if reset_enrollment:
        if input("No puedo verificar la revocación desde aquí. Revoca en Agentes y luego escribe REVOCADO: ").strip() != "REVOCADO":
            raise RuntimeError("reemplazo cancelado; revoca la identidad anterior primero")
        endpoint = server_url
        if path.exists():
            old_state = AgentState.load(path)
            if endpoint and endpoint.rstrip("/") != old_state.data["server_url"]:
                raise ValueError("server URL differs from enrolled agent state")
            endpoint = endpoint or old_state.data["server_url"]
        temporary_path = path.with_name(path.name + ".replacement")
        if temporary_path.exists():
            raise FileExistsError("existe un estado de reemplazo pendiente; revísalo antes de continuar")
        try:
            state = _new_enrollment(temporary_path, endpoint)
            os.replace(temporary_path, path)
            os.chmod(path, 0o600)
            state.path = path
        finally:
            if temporary_path.exists():
                temporary_path.unlink()
    elif path.exists():
        state = AgentState.load(path)
        if server_url and server_url.rstrip("/") != state.data["server_url"]:
            raise ValueError("server URL differs from enrolled agent state")
        if state.data.get("invitation"):
            client = AgentClient(state.data["server_url"], state.data["fingerprint"])
            client.enroll(state, state.data.get("display_name") or socket.gethostname())
    elif enroll:
        state = _new_enrollment(path, server_url)
    else:
        raise FileNotFoundError("agent state not found; run with --enroll")
    if not state.data.get("agent_id"):
        raise ValueError("agent is not enrolled")
    AgentRuntime(state).run_forever()
