"""Composición de la aplicación y punto de entrada operativo."""

import argparse
import hashlib
import ssl
from types import SimpleNamespace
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
    parser.add_argument("--mode", choices=("server", "agent"), default="server",
                        help="server (UI + collector local) o agent remoto standalone")
    parser.add_argument("--server", help="origen HTTPS del servidor de agentes, por ejemplo https://192.168.0.10:8443")
    parser.add_argument("--enroll", action="store_true", help="enrolar con una invitación solicitada de forma oculta")
    parser.add_argument("--reset-enrollment", action="store_true",
                        help="crear una identidad nueva tras revocar la anterior en el servidor")
    parser.add_argument("--state", type=Path,
                        help="archivo privado de estado del agente (por defecto ~/.local/state/soc-discovery-agent/state.json)")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--agent-bind", default="0.0.0.0", help="interfaz HTTPS dedicada al protocolo de agentes")
    parser.add_argument("--agent-port", type=int, default=8443, help="puerto HTTPS dedicado a agentes remotos")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--admin-db", type=Path, default=DEFAULT_ADMIN_DB,
                        help="ruta de la base administrativa del servidor")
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
    if args.mode == "agent":
        from .agent_runtime import run_agent
        state_path = args.state or Path.home() / ".local" / "state" / "soc-discovery-agent" / "state.json"
        try:
            run_agent(state_path, server_url=args.server, enroll=args.enroll,
                      reset_enrollment=args.reset_enrollment)
        except (FileNotFoundError, PermissionError, ValueError, RuntimeError) as error:
            parser.error(str(error))
        return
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
    admin = AdminStore(args.admin_db, config)
    applied_state, applied_runtime = admin.runtime_config_state("applied")
    if applied_state == "invalid":
        admin.close()
        raise RuntimeError("applied runtime configuration is unreadable or uses an unsupported schema; refusing bootstrap")
    latest_status = admin.latest_config_status()
    pending_runtime = None
    if latest_status == "pending":
        desired_state, pending_runtime = admin.runtime_config_state("desired")
        if desired_state != "valid":
            admin.close()
            raise RuntimeError("pending runtime configuration is unreadable; refusing to start scans")
    store = HostStore(args.db, retention_seconds=config.retention, network=str(config.network))
    auth = AuthManager(admin, public_origin)
    if pending_runtime is not None:
        runtime = pending_runtime
    elif applied_state == "valid":
        runtime = applied_runtime
    else:
        legacy = applied_runtime if applied_state == "legacy" else None
        bootstrap_args = args if legacy is None else SimpleNamespace(
            network=str(legacy.network), interface=legacy.interface, interval=legacy.interval,
            timeout=legacy.timeout, workers=legacy.workers, retention=legacy.retention,
            arp_discovery_interval=legacy.arp_discovery_interval,
            icmp_discovery_interval=legacy.icmp_discovery_interval,
            tcp_interval=legacy.tcp_interval, discovery_workers=legacy.discovery_workers,
            tcp_ports=legacy.tcp_ports, bootstrap_disabled=args.bootstrap_disabled,
        )
        bootstrap = bootstrap_scope_from_cli(bootstrap_args)
        store.migrate_scoped(bootstrap, args.db.with_suffix(".before-scopes.sqlite3"))
        workers = legacy.workers if legacy else args.workers
        retention = legacy.retention if legacy else args.retention
        revision = admin.request_runtime_config("system", RuntimeConfig(1, (bootstrap,), workers, retention))
        runtime = RuntimeConfig(revision, (bootstrap,), workers, retention)
    local_l2 = next((scope for scope in runtime.scopes if scope.collector_id == "local" and scope.mode == "l2"), None)
    if local_l2:
        store.migrate_scoped(local_l2, args.db.with_suffix(".before-scopes.sqlite3"))
    else:
        store._ensure_scoped_schema()
    coordinator = RuntimeCoordinator(store, admin, runtime)
    if latest_status == "pending" or applied_state != "valid":
        coordinator.apply(runtime.revision, runtime)
    monitor = MonitorService(store, config)
    monitor.apply_runtime(runtime)
    certificate_der = ssl.PEM_cert_to_DER_cert(args.tls_cert.read_text(encoding="ascii"))
    certificate_fingerprint = hashlib.sha256(certificate_der).hexdigest()
    serve(store, monitor, args.bind, args.port, ROOT / "static", config=runtime, admin=admin, auth=auth, coordinator=coordinator, tls_context=tls_context, agent_bind=args.agent_bind, agent_port=args.agent_port, cert_fingerprint=certificate_fingerprint)


if __name__ == "__main__":
    main()

