"""Composición de la aplicación y punto de entrada operativo."""

import argparse
from pathlib import Path

from .config import MonitorConfig, RuntimeConfig
from .admin import AdminStore
from .auth import AuthManager
from .http import create_tls_context, serve
from .service import MonitorService
from .runtime import RuntimeCoordinator
from .scopes import bootstrap_scope_from_cli
from .store import HostStore


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB = ROOT / "data" / "monitor.sqlite3"
DEFAULT_ADMIN_DB = ROOT / "data" / "admin.sqlite3"
DEFAULT_TLS_CERT = ROOT / "tls" / "server-leaf.crt"
DEFAULT_TLS_KEY = ROOT / "tls" / "server.key"


def main():
    """Parsea CLI, compone dependencias y arranca el monitor."""
    parser = argparse.ArgumentParser(description="Local ICMP/ARP/TCP host monitor")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--agent-bind", default="0.0.0.0", help="interfaz HTTPS dedicada al protocolo de agentes")
    parser.add_argument("--agent-port", type=int, default=8443, help="puerto HTTPS dedicado a agentes remotos")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--network", default="192.0.2.0/24")
    parser.add_argument("--interval", type=int, default=5)
    parser.add_argument("--timeout", type=int, default=1)
    parser.add_argument("--workers", type=int, default=48)
    parser.add_argument("--retention", type=int, default=900)
    parser.add_argument("--interface", default="eth0")
    parser.add_argument("--bootstrap-disabled", action="store_true",
                        help="create a disabled first scope; requires explicit operator enablement")
    parser.add_argument("--arp-discovery-interval", type=int, default=1)
    parser.add_argument("--icmp-discovery-interval", type=int, default=1)
    parser.add_argument("--tcp-interval", type=int, default=15)
    parser.add_argument("--discovery-workers", type=int, default=16)
    parser.add_argument("--tcp-discovery-workers", type=int, default=1)
    parser.add_argument("--discovery-tick-interval", type=float, default=1)
    parser.add_argument("--tls-cert", type=Path, default=DEFAULT_TLS_CERT)
    parser.add_argument("--tls-key", type=Path, default=DEFAULT_TLS_KEY)
    parser.add_argument("--public-origin", help="Origen HTTPS del navegador, obligatorio con bind comodín")
    args = parser.parse_args()
    if not 0 <= args.agent_port <= 65535 or (args.agent_port and args.agent_port == args.port):
        parser.error("--agent-port debe ser un puerto válido y distinto de --port")
    # Validate transport before stores can create/migrate/commit any database.
    tls_context = create_tls_context(args.tls_cert, args.tls_key)
    if not args.public_origin and args.bind in ("0.0.0.0", "::"):
        parser.error("--public-origin es obligatorio con bind comodín")
    try:
        public_origin = AuthManager.normalize_origin(args.public_origin or f"https://{args.bind}:{args.port}")
    except ValueError as error:
        parser.error(str(error))
    config = MonitorConfig(
        args.network, args.interval, args.timeout, workers=args.workers, retention=args.retention,
        interface=args.interface, arp_discovery_interval=args.arp_discovery_interval,
        icmp_discovery_interval=args.icmp_discovery_interval,
        tcp_interval=args.tcp_interval,
        discovery_workers=args.discovery_workers, tcp_discovery_workers=args.tcp_discovery_workers,
        discovery_tick_interval=args.discovery_tick_interval,
    )
    store = HostStore(args.db, retention_seconds=config.retention, network=str(config.network))
    admin = AdminStore(DEFAULT_ADMIN_DB, config)
    auth = AuthManager(admin, public_origin)
    bootstrap = bootstrap_scope_from_cli(args)
    runtime = admin.applied_runtime_config()
    if runtime is None:
        store.migrate_scoped(bootstrap, args.db.with_suffix(".before-scopes.sqlite3"))
        revision = admin.request_runtime_config("system", RuntimeConfig(2, (bootstrap,), args.workers, args.retention))
        runtime = RuntimeConfig(revision, (bootstrap,), args.workers, args.retention)
    else:
        store.migrate_scoped(runtime.scopes[0] if runtime.scopes else bootstrap)
    coordinator = RuntimeCoordinator(store, admin, runtime)
    if admin.snapshot()["status"] == "pending":
        coordinator.apply(runtime.revision, runtime)
    monitor = MonitorService(store, config)
    monitor.apply_runtime(runtime)
    serve(store, monitor, args.bind, args.port, ROOT / "static", config=runtime, admin=admin, auth=auth, coordinator=coordinator, tls_context=tls_context, agent_bind=args.agent_bind, agent_port=args.agent_port)


if __name__ == "__main__":
    main()

