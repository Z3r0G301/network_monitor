"""Persistencia SQLite y reglas de identidad/estado del monitor."""

import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from .probes import normalize_mac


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

    def active_hosts(self, now=None):
        """Devuelve hosts activos ordenados por última actualización."""
        now = time.time() if now is None else float(now)
        with self.lock:
            self._archive_expired(now)
            self.db.commit()
            return [self._host_dict(row) for row in self.db.execute("SELECT * FROM hosts WHERE archived_at IS NULL ORDER BY last_activity DESC,ip ASC").fetchall()]

    def events(self, limit=100):
        """Devuelve eventos globales más recientes primero."""
        with self.lock:
            result = [dict(row) for row in self.db.execute("SELECT id,ip,identity_key,old_status,new_status,timestamp,latency_ms,details FROM events ORDER BY timestamp DESC,id DESC LIMIT ?", (limit,)).fetchall()]
            for event in result:
                event["timestamp_iso"] = utc_iso(event["timestamp"])
            return result

