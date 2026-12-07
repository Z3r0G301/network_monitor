"""Persistencia SQLite y reglas de identidad/estado del monitor."""

import re
import sqlite3
import threading
import time
import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from .probes import normalize_mac
from .scopes import ScopeSpec


def utc_iso(epoch):
    """Convierte epoch UTC a ISO-8601 para la API y el navegador."""
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")


class HostStore:
    """Almacena hosts, comprobaciones por método, descripciones y eventos."""

    def __init__(self, db_path, retention_seconds=900, down_confirmations=3, network="192.0.2.0/24"):
        self.db_path = str(db_path)
        self.network = str(network)
        self.retention_seconds = retention_seconds
        self.down_confirmations = down_confirmations
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self._scoped_migrating = False
        self._initialize_schema()

    def _initialize_schema(self):
        """Crea el esquema y migra bases de versiones anteriores sin perder datos."""
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS hosts (
            ip TEXT PRIMARY KEY, identity_key TEXT, mac TEXT, description TEXT,
            identity_source TEXT, status TEXT NOT NULL, last_probe REAL NOT NULL,
            last_up REAL, last_activity REAL NOT NULL, latency_ms REAL,
            fail_count INTEGER NOT NULL DEFAULT 0, archived_at REAL
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL,
            identity_key TEXT, old_status TEXT, new_status TEXT NOT NULL,
            timestamp REAL NOT NULL, latency_ms REAL, details TEXT
        );
        CREATE INDEX IF NOT EXISTS events_ip_time ON events(ip, timestamp DESC);
        CREATE TABLE IF NOT EXISTS checks (
            identity_key TEXT NOT NULL, method TEXT NOT NULL, target TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'UNKNOWN', last_probe REAL,
            last_success REAL, last_failure REAL, latency_ms REAL,
            fail_count INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(identity_key, method, target)
        );
        CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(hosts)")}
        for name, definition in (("identity_key", "TEXT"), ("mac", "TEXT"),
                                 ("description", "TEXT"), ("identity_source", "TEXT")):
            if name not in columns:
                self.db.execute(f"ALTER TABLE hosts ADD COLUMN {name} {definition}")
        event_columns = {row[1] for row in self.db.execute("PRAGMA table_info(events)")}
        if "identity_key" not in event_columns:
            self.db.execute("ALTER TABLE events ADD COLUMN identity_key TEXT")
        for row in self.db.execute("SELECT ip, identity_key, mac, identity_source FROM hosts").fetchall():
            mac = normalize_mac(row["mac"])
            key = row["identity_key"] or (f"mac:{mac}" if mac else f"unknown:{row['ip']}")
            source = row["identity_source"] or ("mac" if mac else "layer3-ip")
            self.db.execute("UPDATE hosts SET identity_key=?, mac=?, identity_source=? WHERE ip=?",
                            (key, mac, source, row["ip"]))
        self.db.execute("UPDATE events SET identity_key=(SELECT identity_key FROM hosts WHERE hosts.ip=events.ip) WHERE identity_key IS NULL")
        self.db.execute("INSERT OR IGNORE INTO checks(identity_key,method,target,status,last_probe,last_success,latency_ms,fail_count) SELECT identity_key,'icmp',ip,'UNKNOWN',last_probe,NULL,NULL,0 FROM hosts")
        if self.db.execute("SELECT value FROM metadata WHERE key='icmp-history-migration-v2'").fetchone() is None:
            self.db.execute("UPDATE checks SET status='UNKNOWN',last_success=NULL,last_failure=NULL,latency_ms=NULL,fail_count=0 WHERE method='icmp' AND NOT EXISTS (SELECT 1 FROM events e WHERE e.identity_key=checks.identity_key AND lower(e.details) LIKE '%icmp%response%')")
            self.db.execute("INSERT INTO metadata(key,value) VALUES ('icmp-history-migration-v2','complete')")
        self.db.commit()

    def close(self):
        """Cierra la conexión SQLite."""
        with self.lock:
            self.db.close()

    def _event(self, ip, identity_key, old, new, now, latency, details):
        self.db.execute("INSERT INTO events(ip,identity_key,old_status,new_status,timestamp,latency_ms,details) VALUES (?,?,?,?,?,?,?)",
                        (ip, identity_key, old, new, now, latency, details))

    def record_probe(self, ip, is_up, latency_ms, now=None, mac=None, segment="unknown", method="icmp", target=None):
        """Registra una sonda y recalcula el estado combinado del host."""
        now = time.time() if now is None else float(now)
        mac = normalize_mac(mac)
        probe_target = str(target if target is not None else ip)
        requested_key = f"mac:{mac}" if mac else f"{segment}:{ip}"
        source = "mac" if mac else "layer3-ip"
        with self.lock:
            row = self.db.execute("SELECT rowid,* FROM hosts WHERE identity_key=? OR ip=? OR (? IS NOT NULL AND mac=?) LIMIT 1", (requested_key, ip, mac, mac)).fetchone()
            if row is None:
                if not is_up:
                    return {"ip": ip, "status": "UNKNOWN", "changed": False}
                self.db.execute("INSERT INTO hosts(ip,identity_key,mac,description,identity_source,status,last_probe,last_up,last_activity,latency_ms,fail_count,archived_at) VALUES (?,?,?,NULL,?,'UP',?,?,?,?,0,NULL)", (ip, requested_key, mac, source, now, now, now, latency_ms))
                self.db.execute("INSERT INTO checks(identity_key,method,target,status,last_probe,last_success,latency_ms,fail_count) VALUES (?,?,?,'UP',?,?,?,0)", (requested_key, method, probe_target, now, now, latency_ms))
                self._event(ip, requested_key, None, "UP", now, latency_ms, f"first {method} response")
                self.db.commit()
                return {"ip": ip, "identity_key": requested_key, "status": "UP", "changed": True}
            current = row["status"]
            identity_key = f"mac:{mac}" if mac else row["identity_key"] or requested_key
            self.db.execute("UPDATE hosts SET ip=?,identity_key=?,mac=COALESCE(?,mac),identity_source=? WHERE rowid=?", (ip, identity_key, mac, row["identity_source"] or source, row["rowid"]))
            self.db.execute("UPDATE events SET identity_key=? WHERE identity_key IS NULL AND ip=?", (identity_key, row["ip"]))
            check = self.db.execute("SELECT * FROM checks WHERE identity_key=? AND method=? AND target=?", (identity_key, method, probe_target)).fetchone()
            previous = check["status"] if check else "UNKNOWN"
            failures = 0 if is_up else ((check["fail_count"] if check else 0) + 1)
            if is_up:
                method_status = "UP"
            elif failures >= self.down_confirmations:
                method_status = "DOWN"
            elif previous in ("UP", "RETRYING"):
                method_status = "RETRYING"
            else:
                method_status = previous
            if check:
                self.db.execute("UPDATE checks SET status=?,last_probe=?,last_success=CASE WHEN ? THEN ? ELSE last_success END,last_failure=CASE WHEN ? THEN last_failure ELSE ? END,latency_ms=?,fail_count=? WHERE identity_key=? AND method=? AND target=?", (method_status, now, is_up, now, is_up, now, latency_ms if is_up else None, failures, identity_key, method, probe_target))
            else:
                self.db.execute("INSERT INTO checks(identity_key,method,target,status,last_probe,last_success,last_failure,latency_ms,fail_count) VALUES (?,?,?,?,?,?,?,?,?)", (identity_key, method, probe_target, method_status, now, now if is_up else None, None if is_up else now, latency_ms if is_up else None, failures))
            changed = previous != method_status
            activity = row["last_activity"]
            if previous == "UNKNOWN" and is_up:
                self._event(ip, identity_key, None, "UP", now, latency_ms, f"method discovered: {method}")
            elif changed:
                detail = f"{method} method restored" if is_up else (f"{method} retry {failures}/{self.down_confirmations - 1}" if method_status == "RETRYING" else f"{method} method failed")
                self._event(ip, identity_key, previous, method_status, now, latency_ms, detail)
            known = self.db.execute("SELECT COUNT(*) FROM checks WHERE identity_key=? AND last_success IS NOT NULL", (identity_key,)).fetchone()[0]
            any_up = self.db.execute("SELECT 1 FROM checks WHERE identity_key=? AND status='UP' LIMIT 1", (identity_key,)).fetchone() is not None
            any_retrying = self.db.execute("SELECT 1 FROM checks WHERE identity_key=? AND status='RETRYING' LIMIT 1", (identity_key,)).fetchone() is not None
            new_status = "UP" if any_up else ("RETRYING" if any_retrying else ("DOWN" if known else current))
            host_changed = current != new_status
            if host_changed:
                self._event(ip, identity_key, current, new_status, now, latency_ms, f"host status via {method}")
                if (new_status == "DOWN" and current != "DOWN") or (current == "DOWN" and new_status == "UP"):
                    activity = now
            self.db.execute("UPDATE hosts SET status=?,last_probe=?,last_up=CASE WHEN ? THEN ? ELSE last_up END,last_activity=?,latency_ms=?,fail_count=?,archived_at=NULL WHERE rowid=?", (new_status, now, is_up, now, activity, latency_ms if is_up else row["latency_ms"], failures if not is_up else 0, row["rowid"]))
            self.db.commit()
            return {"ip": ip, "identity_key": identity_key, "status": new_status, "changed": changed or host_changed}

    def set_description(self, identity_key, description):
        """Actualiza descripción y conserva el cambio como evento de metadata."""
        value = (description or "").strip() or None
        with self.lock:
            row = self.db.execute("SELECT ip,description,status FROM hosts WHERE identity_key=?", (identity_key,)).fetchone()
            if row is None:
                return
            now = time.time()
            if row["description"] != value:
                self.db.execute("UPDATE hosts SET description=?,last_activity=? WHERE identity_key=?", (value, now, identity_key))
                self._event(row["ip"], identity_key, "METADATA", "METADATA", now, None, f"description changed: {row['description'] or 'sin descripción'} -> {value or 'sin descripción'}")
            self.db.commit()

    def known_targets(self, method):
        """Devuelve IPs activas que ya respondieron por el método indicado."""
        with self.lock:
            return [row[0] for row in self.db.execute("SELECT DISTINCT h.ip FROM hosts h JOIN checks c ON c.identity_key=h.identity_key WHERE h.archived_at IS NULL AND c.method=? AND c.last_success IS NOT NULL ORDER BY h.ip", (method,)).fetchall()]

    def known_checks(self, method=None):
        """Devuelve checks que respondieron, con evidencia para su planificación."""
        with self.lock:
            query = "SELECT h.ip,c.method,c.target,c.status,c.last_probe,c.last_failure,c.fail_count FROM hosts h JOIN checks c ON c.identity_key=h.identity_key WHERE h.archived_at IS NULL AND c.last_success IS NOT NULL"
            params = ()
            if method is not None:
                query += " AND c.method=?"
                params = (method,)
            query += " ORDER BY h.ip,c.method,c.target"
            return [dict(row) for row in self.db.execute(query, params).fetchall()]

    def retry_targets(self, detailed=False):
        """Devuelve comprobaciones en RETRYING que deben tener prioridad."""
        with self.lock:
            rows = [dict(row) for row in self.db.execute("SELECT h.ip,c.method,c.target,c.last_failure,c.fail_count FROM hosts h JOIN checks c ON c.identity_key=h.identity_key WHERE h.archived_at IS NULL AND c.status='RETRYING' ORDER BY c.last_failure ASC").fetchall()]
            if detailed:
                return rows
            return [{key: row[key] for key in ("ip", "method", "target")} for row in rows]

    def _archive_expired(self, now):
        self.db.execute("UPDATE hosts SET archived_at=? WHERE status='DOWN' AND archived_at IS NULL AND ?-last_activity>=?", (now, now, self.retention_seconds))

    def _host_dict(self, row):
        host = dict(row)
        for key in ("last_probe", "last_up", "last_activity", "archived_at"):
            host[key + "_iso"] = utc_iso(host[key])
        host["events"] = [dict(e) for e in self.db.execute("SELECT old_status,new_status,timestamp,latency_ms,details FROM events WHERE identity_key=? ORDER BY timestamp DESC,id DESC LIMIT 20", (host["identity_key"],)).fetchall()]
        for event in host["events"]:
            event["timestamp_iso"] = utc_iso(event["timestamp"])
        host["methods"] = [dict(check) for check in self.db.execute("SELECT method AS name,target,status,last_probe,last_success,last_failure,latency_ms,fail_count FROM checks WHERE identity_key=? AND last_success IS NOT NULL ORDER BY method,target", (host["identity_key"],)).fetchall()]
        for method in host["methods"]:
            for key in ("last_probe", "last_success", "last_failure"):
                method[key + "_iso"] = utc_iso(method[key])
        return host

    def active_hosts(self, scope_id=None, now=None):
        """Devuelve hosts activos ordenados por última actualización."""
        if isinstance(scope_id, (int, float)) and now is None:
            now, scope_id = scope_id, None
        if scope_id is not None:
            return self._scoped_active_hosts(scope_id, now)
        now = time.time() if now is None else float(now)
        with self.lock:
            self._archive_expired(now)
            self.db.commit()
            return [self._host_dict(row) for row in self.db.execute("SELECT * FROM hosts WHERE archived_at IS NULL ORDER BY last_activity DESC,ip ASC").fetchall()]

    def events(self, scope_id=None, limit=100):
        """Devuelve eventos globales más recientes primero."""
        if isinstance(scope_id, int):
            limit, scope_id = scope_id, None
        if scope_id is not None:
            return self._scoped_events(scope_id, limit)
        with self.lock:
            result = [dict(row) for row in self.db.execute("SELECT id,ip,identity_key,old_status,new_status,timestamp,latency_ms,details FROM events ORDER BY timestamp DESC,id DESC LIMIT ?", (limit,)).fetchall()]
            for event in result:
                event["timestamp_iso"] = utc_iso(event["timestamp"])
            return result

    # Scoped persistence is deliberately additive while legacy monitor callers
    # still use the original tables. Later runtime tasks switch those callers
    # atomically after this migration has been verified.
    def _ensure_scoped_schema(self):
        self.db.executescript("""
        PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS scope_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scope_scopes (
            scope_id TEXT PRIMARY KEY, slug TEXT NOT NULL, name TEXT NOT NULL,
            cidr TEXT NOT NULL, mode TEXT NOT NULL, collector_id TEXT NOT NULL,
            interface TEXT, enabled INTEGER NOT NULL, revision INTEGER NOT NULL,
            profile_json TEXT NOT NULL, methods_json TEXT NOT NULL DEFAULT '[]', applied_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scoped_hosts (
            host_id TEXT PRIMARY KEY, scope_id TEXT NOT NULL REFERENCES scope_scopes(scope_id),
            identity_kind TEXT NOT NULL, identity_value TEXT NOT NULL, mac TEXT,
            description TEXT, status TEXT NOT NULL, monitoring_state TEXT NOT NULL,
            last_probe REAL, last_up REAL, last_activity REAL NOT NULL,
            latency_ms REAL, created_at REAL NOT NULL,
            UNIQUE(scope_id, identity_kind, identity_value)
        );
        CREATE TABLE IF NOT EXISTS scoped_addresses (
            address_id INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id TEXT NOT NULL REFERENCES scoped_hosts(host_id),
            scope_id TEXT NOT NULL REFERENCES scope_scopes(scope_id), ip TEXT NOT NULL,
            assigned_at REAL NOT NULL, unassigned_at REAL,
            assignment_version INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS scoped_current_address
            ON scoped_addresses(scope_id, ip) WHERE unassigned_at IS NULL;
        CREATE TABLE IF NOT EXISTS scoped_checks (
            host_id TEXT NOT NULL REFERENCES scoped_hosts(host_id), method TEXT NOT NULL,
            target TEXT NOT NULL, status TEXT NOT NULL, last_probe REAL,
            last_success REAL, last_failure REAL, latency_ms REAL, fail_count INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(host_id, method, target)
        );
        CREATE TABLE IF NOT EXISTS scoped_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, host_id TEXT REFERENCES scoped_hosts(host_id),
            scope_id TEXT NOT NULL REFERENCES scope_scopes(scope_id), observed_ip TEXT NOT NULL,
            old_status TEXT, new_status TEXT NOT NULL, timestamp REAL NOT NULL,
            latency_ms REAL, details TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS scoped_events_scope_time
            ON scoped_events(scope_id, timestamp DESC, id DESC);
        CREATE TABLE IF NOT EXISTS agent_observation_state (
            agent_id TEXT NOT NULL, boot_id TEXT NOT NULL, last_sequence INTEGER NOT NULL,
            PRIMARY KEY(agent_id,boot_id)
        );
        CREATE TABLE IF NOT EXISTS agent_observation_receipts (
            agent_id TEXT NOT NULL, boot_id TEXT NOT NULL, sequence INTEGER NOT NULL,
            payload_digest TEXT NOT NULL, outcome TEXT NOT NULL, details TEXT,
            PRIMARY KEY(agent_id,boot_id,sequence)
        );
        CREATE TABLE IF NOT EXISTS agent_probe_telemetry (
            id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL,
            scope_id TEXT NOT NULL, boot_id TEXT NOT NULL, client_event_id TEXT NOT NULL,
            probe_id TEXT NOT NULL, event_type TEXT NOT NULL, config_revision INTEGER NOT NULL,
            payload_json TEXT NOT NULL, received_at REAL NOT NULL,
            UNIQUE(agent_id,client_event_id)
        );
        CREATE INDEX IF NOT EXISTS agent_probe_telemetry_scope_cursor
            ON agent_probe_telemetry(agent_id,scope_id,id);
        """)
        scope_columns = {row[1] for row in self.db.execute("PRAGMA table_info(scope_scopes)")}
        if "methods_json" not in scope_columns:
            self.db.execute("ALTER TABLE scope_scopes ADD COLUMN methods_json TEXT NOT NULL DEFAULT '[]'")

    def _upsert_scope(self, scope, revision, now):
        import json
        self.db.execute("""
            INSERT INTO scope_scopes(scope_id,slug,name,cidr,mode,collector_id,interface,enabled,revision,profile_json,methods_json,applied_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(scope_id) DO UPDATE SET slug=excluded.slug,name=excluded.name,
                cidr=excluded.cidr,mode=excluded.mode,collector_id=excluded.collector_id,
                interface=excluded.interface,enabled=excluded.enabled,revision=excluded.revision,
                profile_json=excluded.profile_json,methods_json=excluded.methods_json,applied_at=excluded.applied_at
        """, (scope.id, scope.slug, scope.name, str(scope.network), scope.mode,
              scope.collector_id, scope.interface, int(scope.enabled), revision,
              json.dumps(scope.profile.public_dict(), sort_keys=True), json.dumps(scope.methods), now))
        if not scope.enabled:
            self.db.execute("UPDATE scoped_hosts SET monitoring_state='PAUSED' WHERE scope_id=?", (scope.id,))
        else:
            self.db.execute("UPDATE scoped_hosts SET monitoring_state='ACTIVE' WHERE scope_id=?", (scope.id,))

    def migrate_scoped(self, bootstrap_scope, backup_path=None):
        """Creates a backed-up, idempotent scoped view of legacy observations."""
        with self.lock:
            if self._scoped_migrating:
                raise RuntimeError("migración de scopes en curso")
            self._scoped_migrating = True
            try:
                if backup_path:
                    target = sqlite3.connect(str(backup_path))
                    try:
                        self.db.backup(target)
                    finally:
                        target.close()
                self.db.execute("BEGIN IMMEDIATE")
                self._ensure_scoped_schema()
                migrated = self.db.execute("SELECT value FROM scope_metadata WHERE key='scoped_schema_version'").fetchone()
                if migrated is None:
                    self._upsert_scope(bootstrap_scope, 1, time.time())
                    mappings = {}
                    for row in self.db.execute("SELECT * FROM hosts ORDER BY ip").fetchall():
                        mac = normalize_mac(row["mac"])
                        kind, value = ("mac", mac) if mac else ("scope_ip", row["ip"])
                        host_id = str(uuid4())
                        self.db.execute("""
                            INSERT INTO scoped_hosts(host_id,scope_id,identity_kind,identity_value,mac,description,status,monitoring_state,last_probe,last_up,last_activity,latency_ms,created_at)
                            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                        """, (host_id, bootstrap_scope.id, kind, value, mac, row["description"],
                              row["status"], "ACTIVE", row["last_probe"], row["last_up"],
                              row["last_activity"], row["latency_ms"], row["last_activity"]))
                        self.db.execute("""
                            INSERT INTO scoped_addresses(host_id,scope_id,ip,assigned_at,unassigned_at,assignment_version)
                            VALUES (?,?,?,?,?,1)
                        """, (host_id, bootstrap_scope.id, row["ip"], row["last_activity"], row["archived_at"]))
                        mappings[row["identity_key"] or row["ip"]] = host_id
                    for event in self.db.execute("SELECT * FROM events ORDER BY id").fetchall():
                        host_id = mappings.get(event["identity_key"] or event["ip"])
                        self.db.execute("""
                            INSERT INTO scoped_events(host_id,scope_id,observed_ip,old_status,new_status,timestamp,latency_ms,details)
                            VALUES (?,?,?,?,?,?,?,?)
                        """, (host_id, bootstrap_scope.id, event["ip"], event["old_status"],
                              event["new_status"], event["timestamp"], event["latency_ms"],
                              event["details"] or "legacy event"))
                    self.db.execute("INSERT INTO scope_metadata(key,value) VALUES ('scoped_schema_version','1')")
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
            finally:
                self._scoped_migrating = False

    def apply_scopes(self, scopes, revision):
        """Persists the applied scope list and pauses scopes no longer enabled."""
        with self.lock:
            self._ensure_scoped_schema()
            now = time.time()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                # A scope is an identity boundary. Reassigning its collector
                # would make historical observations appear to belong to a
                # different machine, so transfer requires a new scope ID.
                for scope in scopes:
                    previous = self.db.execute(
                        "SELECT collector_id FROM scope_scopes WHERE scope_id=?",
                        (scope.id,),
                    ).fetchone()
                    if previous and previous["collector_id"] != scope.collector_id:
                        raise ValueError("scope owner is immutable")
                received = {scope.id for scope in scopes}
                for scope in scopes:
                    self._upsert_scope(scope, revision, now)
                if received:
                    placeholders = ",".join("?" for _ in received)
                    self.db.execute(f"UPDATE scope_scopes SET enabled=0,revision=?,applied_at=? WHERE scope_id NOT IN ({placeholders})", (revision, now, *received))
                    self.db.execute(f"UPDATE scoped_hosts SET monitoring_state='PAUSED' WHERE scope_id NOT IN ({placeholders})", tuple(received))
                else:
                    self.db.execute("UPDATE scope_scopes SET enabled=0,revision=?,applied_at=?", (revision, now))
                    self.db.execute("UPDATE scoped_hosts SET monitoring_state='PAUSED'")
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def _scoped_active_address(self, scope_id, ip):
        return self.db.execute("""
            SELECT a.*,h.* FROM scoped_addresses a JOIN scoped_hosts h ON h.host_id=a.host_id
            WHERE a.scope_id=? AND a.ip=? AND a.unassigned_at IS NULL
        """, (scope_id, ip)).fetchone()

    def _close_address(self, row, now):
        self.db.execute("UPDATE scoped_addresses SET unassigned_at=? WHERE address_id=?", (now, row["address_id"]))

    def _create_scoped_host(self, scope, kind, value, mac, ip, now):
        host_id = str(uuid4())
        self.db.execute("""
            INSERT INTO scoped_hosts(host_id,scope_id,identity_kind,identity_value,mac,description,status,monitoring_state,last_probe,last_up,last_activity,latency_ms,created_at)
            VALUES (?,?,?,?,?,NULL,'UP','ACTIVE',?,?,?,NULL,?)
        """, (host_id, scope.id, kind, value, mac, now, now, now, now))
        self.db.execute("""
            INSERT INTO scoped_addresses(host_id,scope_id,ip,assigned_at,unassigned_at,assignment_version)
            VALUES (?,?,?,?,NULL,1)
        """, (host_id, scope.id, ip, now))
        return host_id

    def _scoped_host_row(self, host_id):
        return self.db.execute("""
            SELECT h.*,a.ip,a.assignment_version FROM scoped_hosts h
            LEFT JOIN scoped_addresses a ON a.host_id=h.host_id AND a.unassigned_at IS NULL
            WHERE h.host_id=?
        """, (host_id,)).fetchone()

    def assignment_is_current(self, scope_id, host_id, ip, assignment_version):
        """Returns whether a versioned job still addresses the same asset."""
        if not all((scope_id, host_id, ip)) or assignment_version is None:
            return False
        with self.lock:
            row = self.db.execute("""
                SELECT 1 FROM scoped_addresses
                WHERE scope_id=? AND host_id=? AND ip=? AND assignment_version=?
                    AND unassigned_at IS NULL
            """, (scope_id, host_id, ip, assignment_version)).fetchone()
            return row is not None

    def _scoped_event(self, host_id, scope_id, ip, old, new, now, latency, details):
        self.db.execute("""
            INSERT INTO scoped_events(host_id,scope_id,observed_ip,old_status,new_status,timestamp,latency_ms,details)
            VALUES (?,?,?,?,?,?,?,?)
        """, (host_id, scope_id, ip, old, new, now, latency, details))

    def record_observation(self, scope, ip, method, is_up, *, mac=None, target=None, latency_ms=None, now=None, _commit=True):
        """Records one scoped observation without treating IP or MAC as global."""
        now = time.time() if now is None else float(now)
        mac = normalize_mac(mac) if scope.mode == "l2" and method == "arp" else None
        target = str(target if target is not None else ip)
        with self.lock:
            if self._scoped_migrating:
                raise RuntimeError("migración de scopes en curso")
            scope_row = self.db.execute("SELECT enabled FROM scope_scopes WHERE scope_id=?", (scope.id,)).fetchone()
            if scope_row is None:
                raise ValueError("scope no aplicado")
            address = self._scoped_active_address(scope.id, ip)
            host_id = address["host_id"] if address else None
            if is_up and mac:
                shared = self.db.execute("""
                    SELECT 1 FROM scoped_hosts h JOIN scoped_addresses a ON a.host_id=h.host_id
                    WHERE h.scope_id=? AND h.mac=? AND a.unassigned_at IS NULL AND a.ip<>? LIMIT 1
                """, (scope.id, mac, ip)).fetchone() is not None
                mac_host = None if shared else self.db.execute("SELECT * FROM scoped_hosts WHERE scope_id=? AND identity_kind='mac' AND identity_value=?", (scope.id, mac)).fetchone()
                if address and address["mac"] not in (None, mac):
                    self._close_address(address, now)
                    address = None
                    host_id = None
                if not shared and address and address["identity_kind"] == "scope_ip_provisional":
                    self.db.execute("UPDATE scoped_hosts SET identity_kind='mac',identity_value=?,mac=? WHERE host_id=?", (mac, mac, address["host_id"]))
                    host_id = address["host_id"]
                elif not shared and mac_host:
                    host_id = mac_host["host_id"]
                    self.db.execute("UPDATE scoped_addresses SET unassigned_at=? WHERE host_id=? AND unassigned_at IS NULL AND ip<>?", (now, host_id, ip))
                    if not address:
                        self.db.execute("INSERT INTO scoped_addresses(host_id,scope_id,ip,assigned_at,unassigned_at,assignment_version) VALUES (?,?,?,?,NULL,1)", (host_id, scope.id, ip, now))
                elif not host_id:
                    host_id = self._create_scoped_host(scope, "scope_ip_provisional" if shared else "mac", ip if shared else mac, None if shared else mac, ip, now)
            elif is_up and not host_id:
                kind = "scope_ip" if scope.mode == "l3" else "scope_ip_provisional"
                host_id = self._create_scoped_host(scope, kind, ip, None, ip, now)
            if not host_id:
                return {"ip": ip, "scope_id": scope.id, "status": "UNKNOWN", "changed": False}
            row = self._scoped_host_row(host_id)
            current = row["status"]
            created = row["created_at"] == now
            check = self.db.execute("""
                SELECT * FROM scoped_checks WHERE host_id=? AND method=? AND target=?
            """, (host_id, method, target)).fetchone()
            previous = check["status"] if check else "UNKNOWN"
            failures = 0 if is_up else ((check["fail_count"] if check else 0) + 1)
            if is_up:
                method_status = "UP"
            elif failures >= self.down_confirmations:
                method_status = "DOWN"
            elif previous in ("UP", "RETRYING"):
                method_status = "RETRYING"
            else:
                method_status = previous
            self.db.execute("""
                INSERT INTO scoped_checks(host_id,method,target,status,last_probe,last_success,last_failure,latency_ms,fail_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(host_id,method,target) DO UPDATE SET status=excluded.status,last_probe=excluded.last_probe,
                    last_success=CASE WHEN excluded.last_success IS NULL THEN scoped_checks.last_success ELSE excluded.last_success END,
                    last_failure=CASE WHEN excluded.last_failure IS NULL THEN scoped_checks.last_failure ELSE excluded.last_failure END,
                    latency_ms=excluded.latency_ms,fail_count=excluded.fail_count
            """, (host_id, method, target, method_status, now, now if is_up else None,
                  None if is_up else now, latency_ms if is_up else None, failures))
            method_changed = previous != method_status
            if created:
                self._scoped_event(host_id, scope.id, ip, None, "UP", now, latency_ms, f"first {method} response")
            elif previous == "UNKNOWN" and is_up:
                self._scoped_event(host_id, scope.id, ip, None, "UP", now, latency_ms, f"method discovered: {method}")
            elif method_changed:
                detail = (f"{method} method restored" if is_up else
                          (f"{method} retry {failures}/{self.down_confirmations - 1}"
                           if method_status == "RETRYING" else f"{method} method failed"))
                self._scoped_event(host_id, scope.id, ip, previous, method_status, now, latency_ms, detail)
            known = self.db.execute("""
                SELECT COUNT(*) FROM scoped_checks WHERE host_id=? AND last_success IS NOT NULL
            """, (host_id,)).fetchone()[0]
            any_up = self.db.execute("SELECT 1 FROM scoped_checks WHERE host_id=? AND status='UP' LIMIT 1", (host_id,)).fetchone() is not None
            any_retrying = self.db.execute("SELECT 1 FROM scoped_checks WHERE host_id=? AND status='RETRYING' LIMIT 1", (host_id,)).fetchone() is not None
            status = "UP" if any_up else ("RETRYING" if any_retrying else ("DOWN" if known else current))
            host_changed = current != status
            activity = row["last_activity"]
            if host_changed:
                self._scoped_event(host_id, scope.id, ip, current, status, now, latency_ms, f"host status via {method}")
                if (status == "DOWN" and current != "DOWN") or (current == "DOWN" and status == "UP"):
                    activity = now
            self.db.execute("""
                UPDATE scoped_hosts SET status=?,monitoring_state=?,last_probe=?,
                    last_up=CASE WHEN ? THEN ? ELSE last_up END,last_activity=?,
                    latency_ms=? WHERE host_id=?
            """, (status, "ACTIVE" if scope_row["enabled"] else "PAUSED", now, is_up, now,
                  activity, latency_ms if is_up else row["latency_ms"], host_id))
            if _commit:
                self.db.commit()
            result = self._scoped_host_dict(self._scoped_host_row(host_id))
            result["changed"] = method_changed or host_changed
            return result

    def ingest_agent_observations(self, agent_id, boot_id, observations, expected_revision, now=None):
        """Atomically apply an ordered batch and persist idempotency receipts."""
        if (not isinstance(agent_id, str) or not agent_id or not isinstance(boot_id, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", boot_id)
                or not isinstance(observations, list) or not 1 <= len(observations) <= 100):
            raise ValueError("invalid observation batch")
        now = time.time() if now is None else float(now)
        results = []
        with self.lock:
            self._ensure_scoped_schema()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("SELECT last_sequence FROM agent_observation_state WHERE agent_id=? AND boot_id=?", (agent_id, boot_id)).fetchone()
                expected = (row["last_sequence"] + 1) if row else 1
                for observation in observations:
                    if not isinstance(observation, dict):
                        raise ValueError("observation must be an object")
                    sequence = observation.get("sequence")
                    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
                        raise ValueError("invalid observation sequence")
                    canonical = json.dumps(observation, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                    digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
                    receipt = self.db.execute("SELECT payload_digest,outcome,details FROM agent_observation_receipts WHERE agent_id=? AND boot_id=? AND sequence=?", (agent_id, boot_id, sequence)).fetchone()
                    if receipt:
                        results.append({"sequence": sequence, "status": "duplicate" if receipt["payload_digest"] == digest else "conflict"})
                        continue
                    if sequence != expected:
                        self.db.commit()
                        return {"results": results + [{"sequence": sequence, "status": "gap"}], "expected_sequence": expected}
                    outcome, details = "rejected", "invalid observation"
                    applied_scope = None
                    try:
                        scope_id = observation.get("scope_id")
                        scope_row = self.db.execute("SELECT * FROM scope_scopes WHERE scope_id=? AND collector_id=? AND enabled=1", (scope_id, agent_id)).fetchone()
                        revision = observation.get("revision")
                        ip = str(ipaddress.ip_address(observation.get("ip", "")))
                        method = observation.get("method")
                        target = str(observation.get("target", ""))
                        is_up = observation.get("is_up")
                        latency = observation.get("latency_ms")
                        observed_at = observation.get("observed_at")
                        if scope_row is None or isinstance(revision, bool) or not isinstance(revision, int) or revision != expected_revision:
                            raise ValueError("scope or revision rejected")
                        scope = ScopeSpec.from_mapping({"id": scope_row["scope_id"], "slug": scope_row["slug"], "name": scope_row["name"],
                            "cidr": scope_row["cidr"], "mode": scope_row["mode"], "collector_id": scope_row["collector_id"],
                            "interface": scope_row["interface"], "methods": json.loads(scope_row["methods_json"]),
                            "enabled": bool(scope_row["enabled"]), "probe_profile": json.loads(scope_row["profile_json"])})
                        if ipaddress.ip_address(ip) not in scope.network or method not in scope.methods:
                            raise ValueError("target or method rejected")
                        if method == "tcp":
                            if not target.isdigit() or int(target) not in scope.profile.tcp_ports:
                                raise ValueError("TCP target rejected")
                        elif target != ip:
                            raise ValueError("probe target rejected")
                        if method == "arp" and scope_row["mode"] != "l2":
                            raise ValueError("ARP rejected")
                        if not isinstance(is_up, bool) or (latency is not None and (isinstance(latency, bool) or not isinstance(latency, (int, float)) or not 0 <= latency <= 60000)):
                            raise ValueError("probe result rejected")
                        if isinstance(observed_at, bool) or not isinstance(observed_at, (int, float)) or abs(float(observed_at) - now) > 86400:
                            raise ValueError("observation time rejected")
                        if method == "arp" and is_up:
                            from .probes import normalize_mac
                            mac = normalize_mac(observation.get("mac"))
                            if not mac:
                                raise ValueError("ARP MAC rejected")
                        else:
                            mac = None
                        result = self.record_observation(scope, ip, method, is_up, mac=mac, target=target,
                            latency_ms=latency, now=float(observed_at), _commit=False)
                        outcome, details = "applied", None
                    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                        pass
                    self.db.execute("INSERT INTO agent_observation_receipts(agent_id,boot_id,sequence,payload_digest,outcome,details) VALUES (?,?,?,?,?,?)", (agent_id, boot_id, sequence, digest, outcome, details))
                    self.db.execute("INSERT INTO agent_observation_state(agent_id,boot_id,last_sequence) VALUES (?,?,?) ON CONFLICT(agent_id,boot_id) DO UPDATE SET last_sequence=excluded.last_sequence", (agent_id, boot_id, sequence))
                    expected = sequence + 1
                    results.append({"sequence": sequence, "status": outcome})
                self.db.commit()
                return {"results": results, "expected_sequence": expected}
            except BaseException:
                self.db.rollback()
                raise

    def ingest_agent_telemetry(self, agent_id, boot_id, events, expected_revision, now=None):
        """Store bounded probe lifecycle events with a server-owned SSE cursor."""
        if (not isinstance(agent_id, str) or not agent_id or not isinstance(boot_id, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", boot_id)
                or not isinstance(events, list) or not 1 <= len(events) <= 100):
            raise ValueError("invalid telemetry batch")
        now = time.time() if now is None else float(now)
        results=[]
        with self.lock:
            self._ensure_scoped_schema()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for event in events:
                    if not isinstance(event, dict):
                        raise ValueError("invalid telemetry event")
                    event_type=event.get("type")
                    probe_id=event.get("probe_id")
                    client_event_id=event.get("client_event_id")
                    scope_id=event.get("scope_id")
                    revision=event.get("config_revision")
                    scope_row=self.db.execute("SELECT * FROM scope_scopes WHERE scope_id=? AND collector_id=? AND enabled=1",(scope_id,agent_id)).fetchone()
                    if (event_type not in ("probe_started","probe_finished") or not isinstance(probe_id,str)
                            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}",probe_id)
                            or not isinstance(client_event_id,str) or len(client_event_id)>220
                            or isinstance(revision,bool) or revision!=expected_revision or scope_row is None):
                        results.append({"client_event_id":client_event_id,"status":"rejected"}); continue
                    try:
                        ip=str(ipaddress.ip_address(event.get("ip","")))
                        method=event.get("method")
                        target=str(event.get("target",""))
                        scope=ScopeSpec.from_mapping({"id":scope_row["scope_id"],"slug":scope_row["slug"],"name":scope_row["name"],
                            "cidr":scope_row["cidr"],"mode":scope_row["mode"],"collector_id":scope_row["collector_id"],
                            "interface":scope_row["interface"],"methods":json.loads(scope_row["methods_json"]),
                            "enabled":bool(scope_row["enabled"]),"probe_profile":json.loads(scope_row["profile_json"])})
                        if ipaddress.ip_address(ip) not in scope.network or method not in scope.methods:
                            raise ValueError
                        if (method=="tcp" and (not target.isdigit() or int(target) not in scope.profile.tcp_ports)) or (method!="tcp" and target!=ip):
                            raise ValueError
                        if not isinstance(event.get("started_at"),(int,float)):
                            raise ValueError
                        if event_type=="probe_finished" and not isinstance(event.get("success"),bool):
                            raise ValueError
                    except (ValueError,TypeError,KeyError,json.JSONDecodeError):
                        results.append({"client_event_id":client_event_id,"status":"rejected"}); continue
                    exists=self.db.execute("SELECT id FROM agent_probe_telemetry WHERE agent_id=? AND client_event_id=?",(agent_id,client_event_id)).fetchone()
                    if exists:
                        results.append({"client_event_id":client_event_id,"status":"duplicate","event_id":exists["id"]}); continue
                    safe={key:event[key] for key in ("ip","host_id","method","port","target","reason","attempt","started_at","finished_at","success","latency_ms","failure_kind") if key in event}
                    cursor=self.db.execute("INSERT INTO agent_probe_telemetry(agent_id,scope_id,boot_id,client_event_id,probe_id,event_type,config_revision,payload_json,received_at) VALUES (?,?,?,?,?,?,?,?,?)",
                        (agent_id,scope_id,boot_id,client_event_id,probe_id,event_type,expected_revision,json.dumps(safe,separators=(",",":")),now)).lastrowid
                    results.append({"client_event_id":client_event_id,"status":"applied","event_id":cursor})
                self.db.execute("DELETE FROM agent_probe_telemetry WHERE received_at<?",(now-600,))
                self.db.commit()
                return {"results":results}
            except BaseException:
                self.db.rollback()
                raise

    def agent_probe_events_since(self, cursor, agent_id, scope_id=None, limit=200):
        """Return validated remote telemetry with monotonically assigned IDs."""
        if isinstance(cursor,bool) or not isinstance(cursor,int) or cursor<0 or not isinstance(agent_id,str):
            return []
        with self.lock:
            self._ensure_scoped_schema()
            if scope_id:
                rows=self.db.execute("SELECT * FROM agent_probe_telemetry WHERE agent_id=? AND scope_id=? AND id>? ORDER BY id LIMIT ?",(agent_id,scope_id,cursor,limit)).fetchall()
            else:
                rows=self.db.execute("SELECT * FROM agent_probe_telemetry WHERE agent_id=? AND id>? ORDER BY id LIMIT ?",(agent_id,cursor,limit)).fetchall()
        events=[]
        for row in rows:
            event=json.loads(row["payload_json"])
            event.update({"event_id":row["id"],"sequence":row["id"],"agent_id":row["agent_id"],
                "scope_id":row["scope_id"],"boot_id":row["boot_id"],"probe_id":row["probe_id"],
                "type":row["event_type"],"config_revision":row["config_revision"],"received_at":row["received_at"]})
            events.append(event)
        return events

    def recent_agent_probes(self, agent_id, scope_id, now=None):
        """Return starts received in the last 2.5 seconds without a finish."""
        if not scope_id:
            return []
        now=time.time() if now is None else float(now)
        with self.lock:
            self._ensure_scoped_schema()
            rows=self.db.execute("""
                SELECT started.* FROM agent_probe_telemetry started
                WHERE started.agent_id=? AND started.scope_id=? AND started.event_type='probe_started'
                  AND started.received_at>=? AND NOT EXISTS (
                    SELECT 1 FROM agent_probe_telemetry finished
                    WHERE finished.agent_id=started.agent_id AND finished.boot_id=started.boot_id
                      AND finished.probe_id=started.probe_id AND finished.event_type='probe_finished'
                  ) ORDER BY started.id DESC LIMIT 256
            """,(agent_id,scope_id,now-2.5)).fetchall()
        result=[]
        for row in rows:
            event=json.loads(row["payload_json"])
            event.update({"agent_id":agent_id,"scope_id":scope_id,"probe_id":row["probe_id"],"received_at":row["received_at"]})
            result.append(event)
        return result

    def set_scoped_description(self, host_id, description, now=None):
        """Updates metadata by stable host identifier, never by IP."""
        value = (description or "").strip() or None
        now = time.time() if now is None else float(now)
        with self.lock:
            row = self._scoped_host_row(host_id)
            if row is None:
                return
            if row["description"] != value:
                self.db.execute("UPDATE scoped_hosts SET description=?,last_activity=? WHERE host_id=?", (value, now, host_id))
                self._scoped_event(host_id, row["scope_id"], row["ip"], "METADATA", "METADATA", now, None, "description changed")
                self.db.commit()

    def _scoped_host_dict(self, row):
        host = dict(row)
        for key in ("last_probe", "last_up", "last_activity", "created_at"):
            host[key + "_iso"] = utc_iso(host[key])
        host["methods"] = [dict(method) for method in self.db.execute("SELECT method AS name,target,status,last_probe,last_success,last_failure,latency_ms,fail_count FROM scoped_checks WHERE host_id=? AND last_success IS NOT NULL ORDER BY method,target", (host["host_id"],)).fetchall()]
        return host

    def _scoped_active_hosts(self, scope_id, now=None):
        with self.lock:
            rows = self.db.execute("""
                SELECT h.*,a.ip,a.assignment_version FROM scoped_hosts h
                LEFT JOIN scoped_addresses a ON a.host_id=h.host_id AND a.unassigned_at IS NULL
                WHERE h.scope_id=? ORDER BY h.last_activity DESC,h.host_id ASC
            """, (scope_id,)).fetchall()
            return [self._scoped_host_dict(row) for row in rows]

    def _scoped_events(self, scope_id, limit):
        with self.lock:
            result = [dict(row) for row in self.db.execute("SELECT * FROM scoped_events WHERE scope_id=? ORDER BY timestamp DESC,id DESC LIMIT ?", (scope_id, limit)).fetchall()]
            for event in result:
                event["timestamp_iso"] = utc_iso(event["timestamp"])
            return result

    def scoped_activity(self, agent_id=None, scope_id=None, limit=100):
        """Returns newest scoped events with their owning agent and scope labels."""
        try:
            limit = max(1, min(500, int(limit)))
        except (TypeError, ValueError, OverflowError):
            limit = 100
        if scope_id is not None and not isinstance(scope_id, str):
            return []
        if agent_id is not None and not isinstance(agent_id, str):
            return []
        with self.lock:
            tables = {row[0] for row in self.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('scope_scopes','scoped_events','scoped_hosts')"
            )}
            if tables != {"scope_scopes", "scoped_events", "scoped_hosts"}:
                return []
            clauses, parameters = [], []
            if agent_id is not None:
                clauses.append("s.collector_id=?")
                parameters.append(agent_id)
            if scope_id is not None:
                clauses.append("e.scope_id=?")
                parameters.append(scope_id)
            where = " WHERE " + " AND ".join(clauses) if clauses else ""
            rows = self.db.execute(f"""
                SELECT e.id AS event_id,e.host_id,e.scope_id,s.collector_id AS agent_id,
                       s.slug AS scope_slug,s.name AS scope_name,e.observed_ip AS ip,
                       h.description,e.old_status,e.new_status,e.timestamp,e.latency_ms,e.details
                FROM scoped_events e
                JOIN scope_scopes s ON s.scope_id=e.scope_id
                LEFT JOIN scoped_hosts h ON h.host_id=e.host_id AND h.scope_id=e.scope_id
                {where}
                ORDER BY e.timestamp DESC,e.id DESC LIMIT ?
            """, (*parameters, limit)).fetchall()
        result = [dict(row) for row in rows]
        for event in result:
            event["timestamp_iso"] = utc_iso(event["timestamp"])
        return result

    def scoped_scheduler_snapshot(self, scopes):
        """Returns only already-observed checks and retries for enabled scopes."""
        values = {}
        with self.lock:
            for scope in scopes:
                rows = [dict(row) for row in self.db.execute("""
                    SELECT h.host_id,a.ip,a.assignment_version,c.method,c.target,c.status,
                           c.last_probe,c.last_failure,c.fail_count
                    FROM scoped_hosts h
                    JOIN scoped_addresses a ON a.host_id=h.host_id AND a.unassigned_at IS NULL
                    JOIN scoped_checks c ON c.host_id=h.host_id
                    WHERE h.scope_id=? AND h.monitoring_state='ACTIVE' AND c.last_success IS NOT NULL
                    ORDER BY h.host_id,c.method,c.target
                """, (scope.id,)).fetchall()]
                values[scope.id] = {
                    "known_checks": rows,
                    "retries": [row for row in rows if row["status"] == "RETRYING"],
                }
        return values

