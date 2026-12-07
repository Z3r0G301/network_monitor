"""Sondas de red independientes del almacenamiento y del servidor HTTP."""

import json
import math
import re
import socket
import subprocess
import time
from dataclasses import dataclass


PING_TIME = re.compile(r"time[=<]([0-9.]+)\s*ms")
ARP_REPLY = re.compile(r"Unicast reply from \S+ \[([0-9a-f:]{17})\]\s+([0-9.]+)ms", re.IGNORECASE)
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


@dataclass(frozen=True)
class RouteInfo:
    """Kernel-selected route metadata used to constrain L2 evidence."""

    device: str
    gateway: str | None

    @property
    def direct(self):
        return self.gateway is None


@dataclass(frozen=True)
class ProbeResult:
    """Outcome that separates collector faults from destination evidence."""

    success: bool
    latency_ms: float | None
    failure_kind: str | None = None
    mac: str | None = None


def normalize_mac(mac):
    """Devuelve una MAC normalizada o None si el valor no tiene formato válido."""
    if not mac:
        return None
    value = mac.strip().lower()
    return value if MAC.fullmatch(value) else None


def route_for_destination(ip):
    """Returns the selected unicast route without opening network traffic."""
    try:
        result = subprocess.run(["ip", "-j", "route", "get", ip], capture_output=True,
                                text=True, timeout=1, check=False)
        routes = json.loads(result.stdout or "[]")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return None
    if result.returncode != 0 or not isinstance(routes, list) or not routes:
        return None
    route = routes[0]
    device = route.get("dev")
    if not isinstance(device, str) or not device:
        return None
    gateway = route.get("gateway")
    return RouteInfo(device, gateway if isinstance(gateway, str) and gateway else None)


def ping_host(ip, timeout_seconds=1):
    """Ejecuta un ping único y devuelve `(respondio, latencia_ms)`."""
    try:
        result = subprocess.run(["ping", "-c", "1", "-W", str(timeout_seconds), "-n", ip],
                                capture_output=True, text=True,
                                timeout=timeout_seconds + 1, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False, None
    if result.returncode != 0:
        return False, None
    match = PING_TIME.search(result.stdout)
    return True, float(match.group(1)) if match else None


def tcp_connect_host(ip, port, timeout_seconds=1):
    """Intenta abrir una conexión TCP y devuelve ``(respondio, latencia_ms)``."""
    started = time.monotonic()
    try:
        with socket.create_connection((ip, int(port)), timeout=timeout_seconds):
            pass
    except (OSError, ValueError):
        return False, None
    return True, round((time.monotonic() - started) * 1000, 3)


def lookup_mac(ip, interface=None):
    """Consulta la tabla de vecinos local para obtener una MAC observable."""
    try:
        result = subprocess.run(["ip", "-j", "neigh", "show", ip],
                                capture_output=True, text=True, timeout=1, check=False)
        neighbors = json.loads(result.stdout or "[]")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return None
    for neighbor in neighbors:
        mac = normalize_mac(neighbor.get("lladdr"))
        if (mac and (interface is None or neighbor.get("dev") == interface)
                and not any(value in neighbor.get("state", []) for value in ("FAILED", "INCOMPLETE"))):
            return mac
    return None


def arping_host(ip, interface, timeout_seconds=1):
    """Ejecuta ARP activo y devuelve `(respondio, latencia_ms, mac)`."""
    try:
        # iputils arping accepts an integer deadline; scope profiles store floats.
        deadline = str(max(1, math.ceil(float(timeout_seconds))))
        result = subprocess.run(["arping", "-c", "1", "-w", deadline, "-I", interface, ip],
                                capture_output=True, text=True,
                                timeout=timeout_seconds + 1, check=False)
    except (OSError, subprocess.TimeoutExpired, TypeError, ValueError, OverflowError):
        return False, None, None
    match = ARP_REPLY.search(result.stdout)
    if result.returncode != 0 or not match:
        return False, None, None
    return True, float(match.group(2)), normalize_mac(match.group(1))

