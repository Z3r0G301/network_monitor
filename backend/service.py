"""Ciclo de polling ICMP/ARP/TCP y descubrimiento adaptativo."""

from collections import deque
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from uuid import uuid4

from .probes import ProbeResult, arping_host, ping_host, route_for_destination, tcp_connect_host
from .scheduler import MultiScopeScheduler, PrioritizedProbeScheduler
from .store import utc_iso


class MonitorService:
    """Coordina las sondas sin conocer detalles de HTTP ni SQLite."""

    def __init__(self, store, config, agent_id="local", lease=None, observation_sink=None, telemetry_sink=None):
        self.store = store
        self.config = config
        self.agent_id = agent_id
        self.lease = lease
        self.observation_sink = observation_sink
        self.telemetry_sink = telemetry_sink
        self._stop = threading.Event()
        self._status_lock = threading.RLock()
        self._cycle_id = 0
        self._cycle_started_at = None
        self._heartbeat_at = None
        self._last_probe_activity_at = None
        self._last_error = None
        self._probe_sequence = 0
        self._boot_id = str(uuid4())
        self._probe_events = deque(maxlen=512)
        self._probe_records = {}
        self._probe_condition = threading.Condition(self._status_lock)
        self.scheduler = PrioritizedProbeScheduler(config)
        self._runtime_config = None
        self._scoped_scheduler = None
        self._scoped_executor = None
        self._scoped_futures = {}

    def apply_runtime(self, runtime_config):
        """Installs a typed runtime and a persistent bounded scoped executor."""
        with self._status_lock:
            previous = self._scoped_executor
            self._runtime_config = runtime_config
            self._scoped_scheduler = MultiScopeScheduler(runtime_config.for_agent(self.agent_id))
            self._scoped_executor = ThreadPoolExecutor(max_workers=runtime_config.global_workers)
            self._scoped_futures = {}
        if previous:
            previous.shutdown(wait=False, cancel_futures=True)

    def dispatch_scoped(self, snapshot, runner, now=None):
        """Submits due scoped jobs without waiting for slow in-flight probes."""
        now = time.time() if now is None else float(now)
        with self._status_lock:
            if not self._runtime_config or not self._scoped_scheduler or not self._scoped_executor:
                return []
            for future in tuple(self._scoped_futures):
                if not future.done():
                    continue
                try:
                    future.result()
                except Exception as error:
                    self._last_error = type(error).__name__
                self._scoped_futures.pop(future, None)
            scoped_snapshot = {scope_id: dict(values) for scope_id, values in snapshot.items()}
            for job in self._scoped_futures.values():
                values = scoped_snapshot.setdefault(job.scope_id, {})
                values["in_flight"] = int(values.get("in_flight", 0)) + 1
            available = self._runtime_config.global_workers - len(self._scoped_futures)
            if available <= 0:
                return []
            jobs = self._scoped_scheduler.plan(now, scoped_snapshot, available)
            for job in jobs:
                future = self._scoped_executor.submit(runner, job)
                self._scoped_futures[future] = job
            return jobs

    def dispatch_runtime(self, coordinator, now=None):
        """Plans from the applied scoped store and executes only that revision."""
        runtime = coordinator.config()
        with self._status_lock:
            if self._runtime_config is not runtime:
                self.apply_runtime(runtime)
        # Server and agent processes can share one central revision snapshot,
        # but each scheduler receives only scopes assigned to its identity.
        agent_runtime = runtime.for_agent(self.agent_id)
        # Do not spin the planner or emit synthetic probe lifecycle events
        # while a remote agent has no fresh authorization lease.
        if self.lease is not None and not self.lease.valid():
            return []
        scopes = {scope.id: scope for scope in agent_runtime.scopes}
        if not scopes:
            return []
        snapshot = self.store.scoped_scheduler_snapshot(agent_runtime.scopes)
        return self.dispatch_scoped(
            snapshot,
            lambda job: self.execute_scoped(job, scopes[job.scope_id], coordinator),
            now=now,
        )

    def run_once(self):
        """Ejecuta un ciclo y registra un heartbeat al completarlo."""
        with self._status_lock:
            self._cycle_id += 1
            self._cycle_started_at = time.time()
            self._last_error = None
        succeeded = False
        try:
            result = self._run_once()
            succeeded = True
            return result
        except Exception as error:
            with self._status_lock:
                self._last_error = type(error).__name__
            raise
        finally:
            with self._status_lock:
                if succeeded:
                    self._heartbeat_at = time.time()
                self._cycle_started_at = None

    def status_snapshot(self):
        """Devuelve salud del ciclo y una ventana corta de sondas recientes."""
        now = time.time()
        stale_after = max(15, int(self.config.interval * 3))
        with self._status_lock:
            heartbeat = self._heartbeat_at
            started = self._cycle_started_at
            if started is not None:
                activity = self._last_probe_activity_at or started
                scan_status = "STALE" if now - activity > stale_after else "SCANNING"
            elif heartbeat is None:
                scan_status = "STARTING"
            else:
                scan_status = "STALE" if now - heartbeat > stale_after else "HEALTHY"
            for probe_id, record in list(self._probe_records.items()):
                if now - record["started_at"] > 2.5:
                    self._probe_records.pop(probe_id, None)
            recent = [dict(record) for record in self._probe_records.values()]
            return {
                "cycle_id": self._cycle_id,
                "scanning": self._cycle_started_at is not None,
                "scan_status": scan_status,
                "scan_started_at": started,
                "scan_started_at_iso": utc_iso(started),
                "last_probe_activity_at": self._last_probe_activity_at,
                "last_probe_activity_at_iso": utc_iso(self._last_probe_activity_at),
                "heartbeat_at": heartbeat,
                "heartbeat_at_iso": utc_iso(heartbeat),
                "stale_after_seconds": stale_after,
                "last_error": self._last_error,
                "recent_probes": recent,
            }

    def _probe(self, method, ip, target, runner, reason="steady", provenance=None):
        """Ejecuta una sonda y publica su ciclo de vida efímero."""
        started = time.time()
        provenance = dict(provenance or {})
        with self._probe_condition:
            self._last_probe_activity_at = started
            self._probe_sequence += 1
            event_id = self._probe_sequence
            probe_id = f"local-{self._cycle_id}-{event_id}"
            record = {"probe_id": probe_id, "ip": ip, "host_id": ip, "method": method, "port": str(target) if method == "tcp" else None, "target": str(target), "reason": reason, "attempt": 1, "started_at": started, "finished_at": None, "success": None, "latency_ms": None, "failure_kind": None, **provenance}
            self._probe_records[probe_id] = record
            event={"event_id": event_id, "sequence": event_id, "type": "probe_started", "agent_id": provenance.get("collector_id", "local"), "cycle_id": self._cycle_id, **record}
            self._probe_events.append(event)
            if self.telemetry_sink:
                self.telemetry_sink({key:value for key,value in event.items() if key not in ("event_id","sequence","cycle_id")})
            self._probe_condition.notify_all()
        try:
            result = runner()
            if isinstance(result, ProbeResult):
                success, latency, failure_kind = result.success, result.latency_ms, result.failure_kind
            else:
                success = bool(result[0])
                latency = result[1] if len(result) > 1 else None
                failure_kind = None
            return result
        except Exception:
            success, latency, failure_kind = False, None, "collector_error"
            raise
        finally:
            finished = time.time()
            with self._probe_condition:
                self._last_probe_activity_at = finished
                record.update({"finished_at": finished, "success": success, "latency_ms": latency, "failure_kind": failure_kind})
                self._probe_sequence += 1
                event={"event_id": self._probe_sequence, "sequence": self._probe_sequence, "type": "probe_finished", "agent_id": provenance.get("collector_id", "local"), "cycle_id": self._cycle_id, **record}
                self._probe_events.append(event)
                if self.telemetry_sink:
                    self.telemetry_sink({key:value for key,value in event.items() if key not in ("event_id","sequence","cycle_id")})
                self._probe_condition.notify_all()

    def probe_events_since(self, cursor=0, timeout=1.0):
        """Espera eventos de sondas posteriores al cursor para el canal SSE."""
        deadline = time.monotonic() + timeout
        with self._probe_condition:
            while True:
                events = [event for event in self._probe_events if event["event_id"] > cursor]
                if events:
                    return events
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                self._probe_condition.wait(remaining)

    def _ping(self, ip, reason="steady"):
        return self._probe("icmp", ip, ip, lambda: ping_host(ip, self.config.timeout), reason)

    def _arp(self, ip, reason="steady"):
        return self._probe("arp", ip, ip, lambda: arping_host(ip, self.config.interface, self.config.timeout), reason)

    def _tcp(self, ip, port, reason="steady"):
        return self._probe("tcp", ip, port, lambda: tcp_connect_host(ip, port, self.config.timeout), reason)

    def _execute_job(self, job):
        """Ejecuta y persiste un job sin mezclar planificación con transporte."""
        try:
            if job.method == "icmp":
                up, latency = self._ping(job.ip, job.reason)
                self.store.record_probe(job.ip, up, latency, mac=lookup_mac(job.ip) if up else None,
                                        segment=str(self.config.network), method="icmp")
            elif job.method == "arp":
                up, latency, mac = self._arp(job.ip, job.reason)
                self.store.record_probe(job.ip, up, latency, mac=mac,
                                        segment=str(self.config.network), method="arp")
            elif job.method == "tcp":
                up, latency = self._tcp(job.ip, job.target, job.reason)
                self.store.record_probe(job.ip, up, latency, segment=str(self.config.network),
                                        method="tcp", target=job.target)
            else:
                raise ValueError(f"Unsupported probe method: {job.method}")
        except Exception:
            # Un fallo local de una sonda equivale a no obtener respuesta de
            # ese método; no aborta los demás jobs concurrentes.
            if job.method == "arp":
                self.store.record_probe(job.ip, False, None, segment=str(self.config.network), method="arp")
            elif job.method == "tcp":
                self.store.record_probe(job.ip, False, None, segment=str(self.config.network), method="tcp", target=job.target)
            else:
                self.store.record_probe(job.ip, False, None, segment=str(self.config.network), method="icmp")
        return job

    def execute_scoped(self, job, scope, coordinator=None):
        """Executes a scoped job, persisting only accepted destination evidence."""
        if job.scope_id != scope.id:
            raise ValueError("scope del job no coincide")
        if job.method not in scope.methods:
            raise ValueError("método no permitido por el scope")
        provenance = {
            "scope_id": scope.id,
            "collector_id": scope.collector_id,
            "boot_id": self._boot_id,
            "host_id": job.host_id,
            "config_revision": job.config_revision,
            "assignment_version": job.assignment_version,
            "job_sequence": job.sequence,
        }
        route = route_for_destination(job.ip)
        valid_l2_route = route and route.direct and route.device == scope.interface
        valid_collector_route = route and route.device == scope.interface
        if route is None or not valid_collector_route or (scope.mode == "l2" and not valid_l2_route):
            result = self._probe(
                job.method, job.ip, job.target,
                lambda: ProbeResult(False, None, "collector_error"), job.reason, provenance,
            )
            return result
        if job.method == "icmp":
            result = self._probe(
                "icmp", job.ip, job.ip,
                lambda: self._run_if_leased(lambda: ProbeResult(*ping_host(job.ip, scope.profile.timeout_seconds))),
                job.reason, provenance,
            )
        elif job.method == "arp":
            if scope.mode != "l2":
                raise ValueError("ARP no permitido en L3")
            def arp_result():
                up, latency, mac = arping_host(job.ip, scope.interface, scope.profile.timeout_seconds)
                return ProbeResult(up, latency, mac=mac)
            result = self._probe(
                "arp", job.ip, job.ip,
                lambda: self._run_if_leased(arp_result),
                job.reason, provenance,
            )
        elif job.method == "tcp":
            result = self._probe(
                "tcp", job.ip, job.target,
                lambda: self._run_if_leased(lambda: ProbeResult(*tcp_connect_host(job.ip, job.target, scope.profile.timeout_seconds))),
                job.reason, provenance,
            )
        else:
            raise ValueError("método no soportado")
        if result.failure_kind is not None:
            return result
        if coordinator is None:
            return ProbeResult(result.success, result.latency_ms, "unaccepted_result", result.mac)
        if not coordinator.accept_result(job):
            return ProbeResult(result.success, result.latency_ms, "stale_result", result.mac)
        self.store.record_observation(scope, job.ip, job.method, result.success, mac=result.mac,
                                      target=job.target, latency_ms=result.latency_ms)
        if self.observation_sink:
            self.observation_sink({"scope_id": scope.id, "revision": job.config_revision,
                "ip": job.ip, "method": job.method, "target": str(job.target),
                "is_up": bool(result.success), "mac": result.mac,
                "latency_ms": result.latency_ms, "observed_at": time.time()})
        return result

    def _run_if_leased(self, runner):
        """Recheck the remote lease immediately before starting a probe command."""
        if self.lease is not None and not self.lease.valid():
            return ProbeResult(False, None, "lease_expired")
        return runner()

    def _run_once(self):
        """Ejecuta únicamente jobs vencidos con un presupuesto global."""
        jobs = self.scheduler.plan(
            time.time(),
            retries=self.store.retry_targets(detailed=True),
            known_checks=self.store.known_checks(),
        )
        if not jobs:
            return []
        with ThreadPoolExecutor(max_workers=min(self.config.workers, len(jobs))) as pool:
            futures = [pool.submit(self._execute_job, job) for job in jobs]
            for future in as_completed(futures):
                future.result()
        return jobs

    def _wait_delay(self, cycle_started_at, jobs):
        """Calcula la espera sin añadir latencia extra a discovery activo."""
        delay = self.scheduler.next_wake_delay(
            time.time(), self.store.retry_targets(detailed=True), self.store.known_checks(),
        )
        if any(job.reason == "discovery" for job in jobs):
            elapsed = time.monotonic() - cycle_started_at
            delay = min(delay, max(0.0, self.config.discovery_tick_interval - elapsed))
        return delay

    def run_forever(self):
        """Mantiene el polling activo respetando el intervalo configurado."""
        while not self._stop.is_set():
            cycle_started_at = time.monotonic()
            jobs = self.run_once()
            delay = self._wait_delay(cycle_started_at, jobs)
            self._stop.wait(delay)

    def run_runtime_forever(self, coordinator):
        """Continuously dispatches the revisioned scoped runtime without legacy scans."""
        while not self._stop.is_set():
            try:
                self.dispatch_runtime(coordinator)
                with self._status_lock:
                    self._heartbeat_at = time.time()
                    self._last_error = None
            except Exception as error:
                with self._status_lock:
                    self._last_error = type(error).__name__
            self._stop.wait(0.1)

    def stop(self):
        """Solicita el cierre ordenado del ciclo."""
        self._stop.set()
        with self._status_lock:
            executor, self._scoped_executor = self._scoped_executor, None
        if executor:
            executor.shutdown(wait=False, cancel_futures=True)

