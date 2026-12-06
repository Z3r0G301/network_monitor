"""Typed validation for authorized IPv4 monitoring scopes."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re
from typing import Iterable, Mapping
from uuid import UUID, uuid4


_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_METHODS = frozenset(("icmp", "arp", "tcp"))
_MAX_CANDIDATES = 256


@dataclass(frozen=True)
class ProbeProfile:
    """Validated cadence and capacity limits for one scope."""

    interval_seconds: float
    timeout_seconds: float
    retry_delays_seconds: tuple[float, ...]
    max_in_flight: int
    discovery_rate_per_second: float
    max_candidates: int
    tcp_ports: tuple[int, ...]

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> "ProbeProfile":
        if not isinstance(value, Mapping):
            raise ValueError("probe_profile inválido")
        try:
            retry_delays = tuple(float(delay) for delay in value["retry_delays_seconds"])
            ports = tuple(int(port) for port in value["tcp_ports"])
            profile = cls(
                interval_seconds=float(value["interval_seconds"]),
                timeout_seconds=float(value["timeout_seconds"]),
                retry_delays_seconds=retry_delays,
                max_in_flight=int(value["max_in_flight"]),
                discovery_rate_per_second=float(value["discovery_rate_per_second"]),
                max_candidates=int(value["max_candidates"]),
                tcp_ports=ports,
            )
        except (KeyError, TypeError, ValueError):
            raise ValueError("probe_profile inválido") from None
        if (profile.interval_seconds <= 0 or profile.timeout_seconds <= 0
                or profile.discovery_rate_per_second <= 0 or not retry_delays
                or any(delay <= 0 for delay in retry_delays)):
            raise ValueError("intervalos de sondeo inválidos")
        if not 1 <= profile.max_in_flight <= 64:
            raise ValueError("max_in_flight inválido")
        if not 1 <= profile.max_candidates <= _MAX_CANDIDATES:
            raise ValueError("max_candidates inválido")
        if not ports or len(set(ports)) != len(ports) or any(not 1 <= port <= 65535 for port in ports):
            raise ValueError("puertos TCP inválidos")
        return profile

    def public_dict(self) -> dict:
        """Returns only serializable, non-secret profile values."""
        return {
            "interval_seconds": self.interval_seconds,
            "timeout_seconds": self.timeout_seconds,
            "retry_delays_seconds": list(self.retry_delays_seconds),
            "max_in_flight": self.max_in_flight,
            "discovery_rate_per_second": self.discovery_rate_per_second,
            "max_candidates": self.max_candidates,
            "tcp_ports": list(self.tcp_ports),
        }


@dataclass(frozen=True)
class ScopeSpec:
    """One explicitly authorized network and its allowed observations."""

    id: str
    slug: str
    name: str
    network: ipaddress.IPv4Network
    mode: str
    collector_id: str
    interface: str | None
    methods: tuple[str, ...]
    enabled: bool
    profile: ProbeProfile

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> "ScopeSpec":
        """Parses an operator-supplied scope and rejects unsafe combinations."""
        if not isinstance(value, Mapping):
            raise ValueError("scope inválido")
        try:
            scope_id = str(UUID(str(value["id"])))
            slug = str(value["slug"])
            name = str(value["name"]).strip()
            network = ipaddress.ip_network(str(value["cidr"]), strict=False)
            mode = str(value["mode"])
            collector_id = str(value["collector_id"])
            interface_value = value.get("interface")
            interface = str(interface_value).strip() if interface_value is not None else None
            methods = tuple(str(method).lower() for method in value["methods"])
            enabled = value["enabled"]
            profile = ProbeProfile.from_mapping(value["probe_profile"])
        except (KeyError, TypeError, ValueError):
            raise ValueError("scope inválido") from None
        if not isinstance(network, ipaddress.IPv4Network):
            raise ValueError("solo IPv4 está soportado")
        if not _SLUG.fullmatch(slug) or not 1 <= len(slug) <= 63:
            raise ValueError("slug inválido")
        if not name or len(name) > 100 or not collector_id or len(collector_id) > 64:
            raise ValueError("nombre o collector inválido")
        if not isinstance(enabled, bool):
            raise ValueError("enabled inválido")
        if mode not in ("l2", "l3") or not methods or len(set(methods)) != len(methods):
            raise ValueError("modo o métodos inválidos")
        if set(methods) - _METHODS:
            raise ValueError("método no soportado")
        if mode == "l2" and not interface:
            raise ValueError("un scope L2 requiere interfaz")
        if enabled and not interface:
            raise ValueError("un scope habilitado requiere interfaz de salida")
        if mode == "l3" and "arp" in methods:
            raise ValueError("ARP no está permitido en L3")
        candidate_count = network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2
        if candidate_count > profile.max_candidates:
            raise ValueError("CIDR excede max_candidates")
        return cls(scope_id, slug, name, network, mode, collector_id, interface or None,
                   methods, enabled, profile)

    def public_dict(self) -> dict:
        """Serializes this scope for revisions and browser diagnostics."""
        return {
            "id": self.id,
            "slug": self.slug,
            "name": self.name,
            "cidr": str(self.network),
            "mode": self.mode,
            "collector_id": self.collector_id,
            "interface": self.interface,
            "methods": list(self.methods),
            "enabled": self.enabled,
            "probe_profile": self.profile.public_dict(),
        }


def validate_scope_set(scopes: Iterable[ScopeSpec]) -> tuple[ScopeSpec, ...]:
    """Validates cross-scope uniqueness and local-routing ambiguity."""
    values = tuple(scopes)
    identifiers = [scope.id for scope in values]
    slugs = [scope.slug for scope in values]
    if len(identifiers) != len(set(identifiers)) or len(slugs) != len(set(slugs)):
        raise ValueError("IDs o slugs duplicados")
    for index, scope in enumerate(values):
        for other in values[index + 1:]:
            if (scope.enabled and other.enabled and scope.collector_id == other.collector_id
                    and scope.network.overlaps(other.network)):
                raise ValueError("CIDRs solapados en el mismo collector")
    return values


def bootstrap_scope_from_cli(args) -> ScopeSpec:
    """Converts an already running legacy monitor into its first L2 scope."""
    workers = max(1, min(int(getattr(args, "workers", 1)), 64))
    ports = tuple(int(port) for port in getattr(args, "tcp_ports", (22, 80, 443, 445, 3389, 8000, 8080, 8443)))
    return ScopeSpec.from_mapping({
        "id": str(uuid4()),
        "slug": "local",
        "name": "Local network",
        "cidr": str(args.network),
        "mode": "l2",
        "collector_id": "local",
        "interface": args.interface,
        "methods": ["icmp", "arp", "tcp"],
        "enabled": not bool(getattr(args, "bootstrap_disabled", False)),
        "probe_profile": {
            "interval_seconds": getattr(args, "interval", 5),
            "timeout_seconds": getattr(args, "timeout", 1),
            "retry_delays_seconds": list(getattr(args, "retry_delays", (1, 2))),
            "max_in_flight": workers,
            "discovery_rate_per_second": max(1, int(getattr(args, "discovery_workers", workers))),
            "max_candidates": _MAX_CANDIDATES,
            "tcp_ports": list(ports),
        },
    })
