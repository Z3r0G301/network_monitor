"""Configuración tipada y validada del monitor."""

import ipaddress

from .scopes import ScopeSpec, validate_scope_set


class RuntimeConfig:
    """Configuration revision containing every scope active in one collector."""

    def __init__(self, revision, scopes, global_workers, retention_seconds):
        if not isinstance(revision, int) or revision < 1:
            raise ValueError("revision must be positive")
        if not isinstance(global_workers, int) or global_workers < 1:
            raise ValueError("global_workers must be positive")
        if not isinstance(retention_seconds, (int, float)) or retention_seconds <= 0:
            raise ValueError("retention_seconds must be positive")
        self.revision = revision
        self.scopes = validate_scope_set(scopes)
        self.global_workers = global_workers
        self.retention_seconds = retention_seconds

    def scopes_for(self, collector_id):
        """Return only scopes explicitly assigned to one collector identity."""
        if not isinstance(collector_id, str) or not collector_id:
            return ()
        return tuple(scope for scope in self.scopes if scope.collector_id == collector_id)

    def for_agent(self, collector_id):
        """Build an executable snapshot with no other collector's scopes."""
        return RuntimeConfig(self.revision, self.scopes_for(collector_id),
                             self.global_workers, self.retention_seconds)

    def public_snapshot(self):
        """Returns the effective revision without operational secrets."""
        return {
            "revision": self.revision,
            "global_workers": self.global_workers,
            "retention_seconds": self.retention_seconds,
            "scopes": [scope.public_dict() for scope in self.scopes],
        }

    @classmethod
    def from_snapshot(cls, value):
        """Rebuilds a typed runtime configuration stored by AdminStore."""
        try:
            return cls(int(value["revision"]), tuple(ScopeSpec.from_mapping(scope) for scope in value["scopes"]),
                       int(value["global_workers"]), int(value["retention_seconds"]))
        except (KeyError, TypeError, ValueError):
            raise ValueError("configuración runtime inválida") from None


class MonitorConfig:
    """Agrupa los parámetros de polling, red, ARP y persistencia."""

    def __init__(self, network="192.0.2.0/24", interval=5, timeout=1, workers=48,
                 retention=900, interface="eth0", arp_discovery_interval=1,
                 icmp_discovery_interval=1, tcp_interval=15,
                 discovery_workers=16, tcp_discovery_workers=None,
                 discovery_tick_interval=1, retry_delays=(1, 2),
                 tcp_ports=(22, 80, 443, 445, 3389, 8000, 8080, 8443)):
        positive_values = {
            "interval": interval,
            "timeout": timeout,
            "workers": workers,
            "retention": retention,
            "arp_discovery_interval": arp_discovery_interval,
            "icmp_discovery_interval": icmp_discovery_interval,
            "tcp_interval": tcp_interval,
            "discovery_tick_interval": discovery_tick_interval,
        }
        for name, value in positive_values.items():
            if value <= 0:
                raise ValueError(f"{name} must be positive")
        if discovery_workers < 0:
            raise ValueError("discovery_workers cannot be negative")
        tcp_discovery_workers = min(1, discovery_workers) if tcp_discovery_workers is None else tcp_discovery_workers
        if tcp_discovery_workers < 0 or tcp_discovery_workers > discovery_workers:
            raise ValueError("tcp_discovery_workers must be between zero and discovery_workers")
        normalized_retry_delays = tuple(float(delay) for delay in retry_delays)
        if not normalized_retry_delays or any(delay <= 0 for delay in normalized_retry_delays):
            raise ValueError("retry_delays must contain positive delays")
        self.network = ipaddress.ip_network(network, strict=False)
        self.interval = interval
        self.timeout = timeout
        self.workers = workers
        self.retention = retention
        self.interface = interface
        self.arp_discovery_interval = arp_discovery_interval
        self.icmp_discovery_interval = icmp_discovery_interval
        self.tcp_interval = tcp_interval
        self.discovery_workers = discovery_workers
        self.tcp_discovery_workers = tcp_discovery_workers
        self.discovery_tick_interval = discovery_tick_interval
        self.retry_delays = normalized_retry_delays
        self.tcp_ports = tuple(int(port) for port in tcp_ports)

    def public_snapshot(self):
        """Expone la configuración efectiva sin incluir secretos ni mutadores."""
        return {
            "read_only": True,
            "timestamp_storage": "UTC",
            "network": str(self.network),
            "interface": self.interface,
            "interval_seconds": self.interval,
            "timeout_seconds": self.timeout,
            "workers": self.workers,
            "retention_seconds": self.retention,
            "arp_discovery_interval_seconds": self.arp_discovery_interval,
            "icmp_discovery_interval_seconds": self.icmp_discovery_interval,
            "tcp_interval_seconds": self.tcp_interval,
            "discovery_workers": self.discovery_workers,
            "tcp_discovery_workers": self.tcp_discovery_workers,
            "discovery_tick_interval_seconds": self.discovery_tick_interval,
            "retry_delays_seconds": list(self.retry_delays),
            "tcp_ports": list(self.tcp_ports),
        }

