"""Planificación de sondas por vencimiento, prioridad y presupuesto global."""

from collections import deque
from dataclasses import dataclass
import ipaddress


@dataclass(frozen=True)
class ProbeJob:
    """Una sonda concreta que el servicio puede ejecutar una sola vez."""

    ip: str
    method: str
    target: str
    reason: str

    @property
    def key(self):
        """Identidad que impide dos sondas iguales en una misma pasada."""
        return (self.ip, self.method, self.target)


@dataclass(frozen=True)
class ScopedProbeJob:
    """One versioned probe that cannot outlive its scope assignment."""

    scope_id: str
    collector_id: str
    host_id: str | None
    ip: str
    method: str
    target: str
    reason: str
    config_revision: int
    assignment_version: int | None
    sequence: int


class MultiScopeScheduler:
    """Plans steady/retry probes and rate-limited discovery for each allowed method."""

    def __init__(self, config):
        self.config = config
        self._cursor = {}
        self._last_discovery = {}
        self._method_cursor = {}
        self._sequence = 0

    def _job(self, scope, row, method, target, reason):
        self._sequence += 1
        return ScopedProbeJob(scope.id, scope.collector_id, row.get("host_id") if row else None,
                               row["ip"] if row else target[0], method,
                               str(target if row else target[1]), reason,
                               self.config.revision, row.get("assignment_version") if row else None,
                               self._sequence)

    @staticmethod
    def _address_count(scope):
        return scope.network.num_addresses if scope.network.prefixlen >= 31 else scope.network.num_addresses - 2

    @staticmethod
    def _address_at(scope, index):
        start = int(scope.network.network_address) if scope.network.prefixlen >= 31 else int(scope.network.network_address) + 1
        return str(ipaddress.ip_address(start + index))

    def _next_tcp_discovery(self, scope):
        ports = scope.profile.tcp_ports
        address_count = self._address_count(scope)
        if not address_count or not ports:
            return None
        key = (scope.id, "tcp")
        index = self._cursor.get(key, 0) % (address_count * len(ports))
        self._cursor[key] = index + 1
        return self._address_at(scope, index // len(ports)), str(ports[index % len(ports)])

    def _next_presence_discovery(self, scope, method):
        """Walks the configured network for ICMP or L2 ARP evidence."""
        address_count = self._address_count(scope)
        if not address_count:
            return None
        key = (scope.id, method)
        index = self._cursor.get(key, 0) % address_count
        self._cursor[key] = index + 1
        ip = self._address_at(scope, index)
        return ip, ip

    def _next_discovery(self, scope, method):
        if method == "tcp":
            return self._next_tcp_discovery(scope)
        if method in ("icmp", "arp"):
            return self._next_presence_discovery(scope, method)
        return None

    def plan(self, now, snapshot, available_slots):
        """Returns retries first, then one bounded discovery candidate per scope."""
        selected = []
        retries = []
        scopes = {scope.id: scope for scope in self.config.scopes if scope.enabled}
        for scope_id, values in snapshot.items():
            scope = scopes.get(scope_id)
            if not scope:
                continue
            for row in values.get("retries", ()):
                retries.append((row.get("last_failure") or 0, scope, row))
        for _, scope, row in sorted(retries, key=lambda item: (item[0], item[1].id)):
            if len(selected) >= available_slots:
                return selected
            selected.append(self._job(scope, row, row["method"], row["target"], "retry"))
        for scope in self.config.scopes:
            if len(selected) >= available_slots:
                break
            values = snapshot.get(scope.id, {})
            if not scope.enabled:
                continue
            methods = [method for method in ("icmp", "arp", "tcp") if method in scope.methods]
            if not methods:
                continue
            in_flight = int(values.get("in_flight", 0))
            planned = 0
            if in_flight >= scope.profile.max_in_flight:
                continue
            start = self._method_cursor.get(scope.id, 0) % len(methods)
            for offset in range(len(methods)):
                if len(selected) >= available_slots:
                    break
                if in_flight + planned >= scope.profile.max_in_flight:
                    break
                method_index = (start + offset) % len(methods)
                method = methods[method_index]
                key = (scope.id, method)
                last = self._last_discovery.get(key)
                if last is not None and now - last < 1 / scope.profile.discovery_rate_per_second:
                    continue
                candidate = self._next_discovery(scope, method)
                if candidate:
                    selected.append(self._job(scope, None, method, candidate, "discovery"))
                    self._last_discovery[key] = now
                    self._method_cursor[scope.id] = (method_index + 1) % len(methods)
                    planned += 1
        return selected

    def coverage_seconds(self, scope):
        """Estimates one TCP discovery lap without materializing IP × port pairs."""
        candidates = self._address_count(scope) * len(scope.profile.tcp_ports)
        return candidates / scope.profile.discovery_rate_per_second


class PrioritizedProbeScheduler:
    """Convierte evidencia persistida en una lista corta y ordenada de sondas.

    El estado de discovery es intencionalmente efímero: SQLite conserva qué
    checks son conocidos y este objeto solo recuerda el cursor del recorrido
    actual. Reiniciar el proceso puede iniciar una nueva ronda, pero nunca
    elimina identidad, estado ni historial de un host.
    """

    METHODS = ("icmp", "arp", "tcp")

    def __init__(self, config):
        self.config = config
        self._discovery_pending = {method: deque() for method in self.METHODS}
        self._last_discovery_completed = {method: None for method in self.METHODS}
        self._discovery_active = set()
        self._discovery_cursor = {"icmp|arp": 0, "tcp": 0, "icmp|arp|tcp": 0}

    @staticmethod
    def _key(row):
        return (str(row["ip"]), str(row["method"]), str(row["target"]))

    def _steady_interval(self, method):
        return self.config.tcp_interval if method == "tcp" else self.config.interval

    def _discovery_interval(self, method):
        if method == "icmp":
            return self.config.icmp_discovery_interval
        if method == "arp":
            return self.config.arp_discovery_interval
        raise ValueError(f"Discovery interval not defined for {method}")

    def _retry_delay(self, row):
        """Da 1 s al primer retry y 2 s al segundo, sin crecer indefinidamente."""
        failures = max(1, int(row.get("fail_count") or 1))
        index = min(failures - 1, len(self.config.retry_delays) - 1)
        return self.config.retry_delays[index]

    def _retry_is_due(self, row, now):
        last_failure = row.get("last_failure")
        return last_failure is None or now >= float(last_failure) + self._retry_delay(row)

    def _start_presence_discovery(self, method, known_keys):
        """Prepara ICMP o ARP para IPs que nunca respondieron por ese método."""
        candidates = []
        for address in self.config.network.hosts():
            ip = str(address)
            key = (ip, method, ip)
            if key not in known_keys:
                candidates.append(key)
        self._discovery_pending[method] = deque(candidates)
        if candidates:
            self._discovery_active.add(method)
        else:
            self._discovery_active.discard(method)

    def _enqueue_tcp_bootstrap(self, known_keys, known_checks):
        """Mantiene un carrusel de puertos TCP para hosts con presencia.

        Cada candidato no confirmado vuelve al final de la cola después de
        lanzarse. Así no se espera una ronda de decenas de minutos para
        volver a revisar un puerto cerrado, pero tampoco se barre a ciegas una
        IP que no responde ICMP ni ARP. Un éxito lo convierte en check
        conocido y lo elimina del carrusel en la siguiente planificación.
        """
        present_ips = {
            str(row["ip"]) for row in known_checks
            if row["method"] in ("icmp", "arp") and row.get("status") == "UP"
        }
        candidates = {
            (ip, "tcp", str(port))
            for ip in present_ips for port in self.config.tcp_ports
            if (ip, "tcp", str(port)) not in known_keys
        }
        pending = self._discovery_pending["tcp"]
        # Descartar hosts que ya no tienen presencia y puertos ya conocidos.
        pending = deque(candidate for candidate in pending if candidate in candidates)
        self._discovery_pending["tcp"] = pending
        pending_keys = set(pending)
        for candidate in sorted(candidates, key=lambda item: (item[0], int(item[2]))):
            if candidate not in pending_keys:
                pending.append(candidate)
        if pending:
            self._discovery_active.add("tcp")
        else:
            self._discovery_active.discard("tcp")

    def _ensure_discovery_rounds(self, now, known_keys, known_checks):
        if self.config.discovery_workers <= 0:
            self._discovery_active.clear()
            for method in self.METHODS:
                self._discovery_pending[method].clear()
            return
        for method in ("icmp", "arp"):
            if self._discovery_pending[method]:
                continue
            completed = self._last_discovery_completed[method]
            if completed is None or now - completed >= self._discovery_interval(method):
                self._start_presence_discovery(method, known_keys)
                if not self._discovery_pending[method]:
                    self._last_discovery_completed[method] = now
        self._enqueue_tcp_bootstrap(known_keys, known_checks)

    def _next_discovery_jobs(self, limit, excluded_keys, now, methods=None):
        """Extrae una porción justa de las rondas de discovery activas."""
        methods = tuple(methods or self.METHODS)
        cursor_key = "|".join(methods)
        jobs = []
        while len(jobs) < limit:
            selected = False
            for offset in range(len(methods)):
                index = (self._discovery_cursor[cursor_key] + offset) % len(methods)
                method = methods[index]
                if method not in self._discovery_active:
                    continue
                pending = self._discovery_pending[method]
                while pending:
                    ip, job_method, target = pending.popleft()
                    if (ip, job_method, target) in excluded_keys:
                        continue
                    job = ProbeJob(ip, job_method, target, "discovery")
                    jobs.append(job)
                    excluded_keys.add(job.key)
                    self._discovery_cursor[cursor_key] = (index + 1) % len(methods)
                    selected = True
                    break
                if not pending:
                    if method != "tcp":
                        self._last_discovery_completed[method] = now
                    self._discovery_active.discard(method)
                if selected:
                    break
            if not selected:
                break
        return jobs

    def plan(self, now, retries, known_checks):
        """Devuelve los trabajos vencidos en orden retry, steady y discovery."""
        capacity = max(1, int(self.config.workers))
        known_keys = {self._key(row) for row in known_checks}
        selected = []
        selected_keys = set()

        due_retries = [row for row in retries if self._retry_is_due(row, now)]
        for row in sorted(due_retries, key=lambda row: (row.get("last_failure") or 0, self._key(row))):
            job = ProbeJob(str(row["ip"]), str(row["method"]), str(row["target"]), "retry")
            if job.key not in selected_keys and len(selected) < capacity:
                selected.append(job)
                selected_keys.add(job.key)

        self._ensure_discovery_rounds(now, known_keys, known_checks)
        discovery_reserve = min(
            max(0, int(self.config.discovery_workers)),
            capacity - len(selected),
        ) if self._discovery_active else 0
        retry_keys = {self._key(row) for row in retries}
        due_known = [
            row for row in known_checks
            if self._key(row) not in retry_keys
            and (row.get("last_probe") is None or now - float(row["last_probe"]) >= self._steady_interval(row["method"]))
        ]
        deferred_steady = []
        for row in sorted(due_known, key=lambda row: (row.get("last_probe") or 0, self._key(row))):
            job = ProbeJob(str(row["ip"]), str(row["method"]), str(row["target"]), "steady")
            if job.key in selected_keys:
                continue
            if len(selected) < capacity - discovery_reserve:
                selected.append(job)
                selected_keys.add(job.key)
            else:
                deferred_steady.append(job)

        discovery_limit = min(discovery_reserve, capacity - len(selected))
        tcp_quota = min(self.config.tcp_discovery_workers, discovery_limit // 4)
        presence_quota = discovery_limit - tcp_quota
        discovery_jobs = self._next_discovery_jobs(
            presence_quota, selected_keys, now, methods=("icmp", "arp"),
        )
        discovery_jobs.extend(self._next_discovery_jobs(
            tcp_quota, selected_keys, now, methods=("tcp",),
        ))
        discovery_jobs.extend(self._next_discovery_jobs(
            discovery_limit - len(discovery_jobs), selected_keys, now, methods=("icmp", "arp"),
        ))
        selected.extend(discovery_jobs)
        for job in deferred_steady:
            if len(selected) >= capacity:
                break
            if job.key not in selected_keys:
                selected.append(job)
                selected_keys.add(job.key)
        return selected

    def next_wake_delay(self, now, retries, known_checks=()):
        """Devuelve la espera al próximo retry/check vencido o heartbeat normal."""
        due_times = [
            float(row["last_failure"]) + self._retry_delay(row)
            for row in retries if row.get("last_failure") is not None
        ]
        retry_keys = {self._key(row) for row in retries}
        due_times.extend(
            float(row["last_probe"] or now) + self._steady_interval(row["method"])
            for row in known_checks if self._key(row) not in retry_keys
        )
        if self._discovery_active:
            due_times.append(now + self.config.discovery_tick_interval)
        due_times.append(now + self.config.interval)
        return max(0.0, min(due_times) - now)
