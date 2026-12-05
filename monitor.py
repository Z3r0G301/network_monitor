"""Fachada de compatibilidad para el backend modular del monitor.

Las implementaciones viven en `backend/`; este módulo conserva los imports y
el comando histórico usados por pruebas, operadores y systemd.
"""

from backend.app import main
from backend.config import MonitorConfig
from backend.http import make_handler, serve
from backend.probes import arping_host, lookup_mac, normalize_mac, ping_host, tcp_connect_host
from backend.service import MonitorService
from backend.store import HostStore, utc_iso

__all__ = [
    "HostStore", "MonitorConfig", "MonitorService", "arping_host",
    "lookup_mac", "make_handler", "normalize_mac", "ping_host", "serve", "tcp_connect_host",
    "utc_iso",
]


if __name__ == "__main__":
    main()

