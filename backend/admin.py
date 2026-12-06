"""Persistencia de configuración administrativa y auditoría local.

Esta fase solo registra la configuración efectiva: la API todavía no permite
editarla. La base está separada del histórico de hosts para que credenciales y
revisiones futuras nunca se mezclen con los datos operativos del monitor.
"""

import json
import hashlib
import hmac
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

from .store import utc_iso


class AdminStore:
    """Almacena revisiones de configuración y eventos administrativos."""

    def __init__(self, db_path, initial_config=None):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            descriptor = os.open(self.db_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
        self.db = sqlite3.connect(self.db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        try:
            self._initialize(initial_config)
        except BaseException:
            self.db.close()
            raise

    def _initialize(self, initial_config):
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        if hasattr(initial_config, "public_snapshot"):
            initial_config = initial_config.public_snapshot()
        with self.lock:
            # Refuse unknown future schemas before any CREATE/UPDATE, rather
            # than partially modifying a database belonging to newer code.
            if self.db.execute("SELECT 1 FROM sqlite_master WHERE name='schema_meta' AND type='table'").fetchone():
                row = self.db.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
                if row and int(row[0]) not in (1, 2, 3):
                    raise ValueError("versión administrativa no soportada")
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY, value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS config_revisions (
                revision INTEGER PRIMARY KEY,
                status TEXT NOT NULL,
                config_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                applied_at REAL,
                error TEXT
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                revision INTEGER,
                details_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS admin_users (
                user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash BLOB NOT NULL,
                salt BLOB NOT NULL,
                algorithm TEXT NOT NULL,
                parameters_json TEXT NOT NULL,
                credential_generation INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                kind TEXT NOT NULL,
                created_at REAL NOT NULL,
                enabled INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', '3');
            """)
            version = int(self.db.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0])
            if version not in (1, 2, 3):
                raise ValueError("versión administrativa no soportada")
            if version in (1, 2):
                self.db.execute("UPDATE schema_meta SET value='3' WHERE key='schema_version'")
            self.db.execute(
                "INSERT OR IGNORE INTO agents(agent_id,display_name,kind,created_at,enabled) VALUES ('local','Este servidor','local',?,1)",
                (time.time(),),
            )
            if initial_config is not None and self.db.execute("SELECT 1 FROM config_revisions LIMIT 1").fetchone() is None:
                now = time.time()
                config = json.dumps(initial_config, sort_keys=True, separators=(",", ":"))
                self.db.execute("INSERT INTO config_revisions(revision,status,config_json,created_at,applied_at) VALUES (1,'applied',?,?,?)", (config, now, now))
                self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)", (now, "system", "configuration_bootstrapped", 1, json.dumps({"source": "effective_runtime_config"})))
            self.db.commit()

    def snapshot(self):
        """Devuelve estado de revisiones sin exponer SQL ni datos internos."""
        with self.lock:
            desired = self.db.execute("SELECT * FROM config_revisions ORDER BY revision DESC LIMIT 1").fetchone()
            applied = self.db.execute("SELECT * FROM config_revisions WHERE status='applied' ORDER BY revision DESC LIMIT 1").fetchone()
            return {
                "schema_version": int(self.db.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]),
                "desired_revision": desired["revision"],
                "applied_revision": applied["revision"] if applied else None,
                "status": desired["status"],
                "desired": json.loads(desired["config_json"]),
                "applied_at": applied["applied_at"] if applied else None,
            }

    def list_agents(self):
        """Lista agentes con campos públicos y orden estable por identidad."""
        with self.lock:
            rows = self.db.execute(
                "SELECT agent_id,display_name,kind,created_at,enabled FROM agents ORDER BY agent_id"
            ).fetchall()
        return [self._public_agent(row) for row in rows]

    def get_agent(self, agent_id):
        """Obtiene un agente por ID sin exponer campos internos de la base."""
        if not isinstance(agent_id, str) or not agent_id:
            return None
        with self.lock:
            row = self.db.execute(
                "SELECT agent_id,display_name,kind,created_at,enabled FROM agents WHERE agent_id=?",
                (agent_id,),
            ).fetchone()
        return self._public_agent(row) if row else None

    @staticmethod
    def _public_agent(row):
        return {
            "agent_id": row["agent_id"],
            "display_name": row["display_name"],
            "kind": row["kind"],
            "created_at": row["created_at"],
            "enabled": bool(row["enabled"]),
        }

    def request_runtime_config(self, actor, config):
        """Persists a validated desired runtime revision without applying it."""
        from .config import RuntimeConfig
        if not isinstance(config, RuntimeConfig) or not isinstance(actor, str) or not actor:
            raise ValueError("configuración runtime inválida")
        with self.lock:
            revision = (self.db.execute("SELECT COALESCE(MAX(revision),0)+1 FROM config_revisions").fetchone()[0])
            if config.revision != revision:
                config = RuntimeConfig(revision, config.scopes, config.global_workers, config.retention_seconds)
            payload = json.dumps(config.public_snapshot(), sort_keys=True, separators=(",", ":"))
            now = time.time()
            self.db.execute("INSERT INTO config_revisions(revision,status,config_json,created_at) VALUES (?,'pending',?,?)", (revision, payload, now))
            self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)", (now, actor, "configuration_requested", revision, json.dumps({"source":"runtime"})))
            self.db.commit()
            return revision

    def mark_config_applied(self, revision):
        """Marks a desired revision applied after RuntimeCoordinator swaps it."""
        with self.lock:
            now = time.time()
            updated = self.db.execute("UPDATE config_revisions SET status='applied',applied_at=?,error=NULL WHERE revision=? AND status='pending'", (now, revision))
            if updated.rowcount != 1:
                raise ValueError("revisión pendiente no encontrada")
            self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)", (now, "system", "configuration_applied", revision, "{}"))
            self.db.commit()

    def mark_config_failed(self, revision, code):
        """Records a bounded application failure without exposing internals."""
        if code not in {"invalid", "storage", "runtime"}:
            code = "runtime"
        with self.lock:
            now = time.time()
            self.db.execute("UPDATE config_revisions SET status='failed',error=? WHERE revision=? AND status='pending'", (code, revision))
            self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)", (now, "system", "configuration_failed", revision, json.dumps({"code":code})))
            self.db.commit()

    def applied_runtime_config(self):
        """Returns the newest applied typed configuration, if it is one."""
        from .config import RuntimeConfig
        with self.lock:
            row = self.db.execute("SELECT config_json FROM config_revisions WHERE status='applied' ORDER BY revision DESC LIMIT 1").fetchone()
        if not row:
            return None
        try:
            return RuntimeConfig.from_snapshot(json.loads(row["config_json"]))
        except (ValueError, TypeError, json.JSONDecodeError):
            return None

    def audit_events(self):
        with self.lock:
            return [dict(row) for row in self.db.execute("SELECT id,timestamp,actor,action,revision,details_json FROM audit_log ORDER BY id").fetchall()]

    @staticmethod
    def unavailable_snapshot():
        """Contrato estable cuando el diagnóstico no puede comprobarse."""
        return {
            "available": False, "schema_version": None,
            "desired_revision": None, "applied_revision": None, "status": None,
            "runtime_matches_applied": None, "applied_at_iso": None,
            "last_event": None,
        }

    def public_snapshot(self, runtime_config=None):
        """Lee un resumen coherente y acotado sin escribir ni serializar secretos.

        Una sola sentencia mantiene el mismo snapshot incluso si otro proceso
        escribe. No se carga el JSON deseado ni se recorre toda la auditoría.
        La comparación usa exclusivamente la revisión aplicada registrada.
        """
        try:
            with self.lock:
                row = self.db.execute("""
                    WITH desired AS (
                        SELECT revision,status FROM config_revisions ORDER BY revision DESC LIMIT 1
                    ), applied AS (
                        SELECT revision,config_json,applied_at FROM config_revisions
                        WHERE status='applied' ORDER BY revision DESC LIMIT 1
                    ), last_event AS (
                        SELECT timestamp,action,revision FROM audit_log ORDER BY id DESC LIMIT 1
                    )
                    SELECT (SELECT value FROM schema_meta WHERE key='schema_version') AS schema_version,
                        d.revision AS desired_revision,d.status,
                        a.revision AS applied_revision,a.config_json,a.applied_at,
                        e.timestamp AS event_timestamp,e.action AS event_action,e.revision AS event_revision
                    FROM (SELECT 1) AS base
                    LEFT JOIN desired d ON 1=1 LEFT JOIN applied a ON 1=1
                    LEFT JOIN last_event e ON 1=1
                """).fetchone()
            if int(row["schema_version"]) not in (1, 2, 3) or row["desired_revision"] is None:
                return self.unavailable_snapshot()
            runtime = runtime_config.public_snapshot() if hasattr(runtime_config, "public_snapshot") else runtime_config
            try:
                applied_config = json.loads(row["config_json"]) if row["config_json"] is not None else None
            except (ValueError, TypeError):
                applied_config = None
            matches = runtime == applied_config if isinstance(runtime, dict) and isinstance(applied_config, dict) else None
            actions = {"configuration_bootstrapped", "configuration_requested", "configuration_applied", "configuration_failed", "configuration_rejected"}
            # Unknown action/status text is not trusted as a public diagnostic:
            # free-form messages belong in the private audit details instead.
            last_event = None if row["event_action"] is None else {
                "action": row["event_action"] if row["event_action"] in actions else "unknown",
                "revision": row["event_revision"],
                "timestamp_iso": utc_iso(row["event_timestamp"]),
            }
            return {
                "available": True, "schema_version": int(row["schema_version"]),
                "desired_revision": row["desired_revision"],
                "applied_revision": row["applied_revision"],
                "status": row["status"] if row["status"] in {"pending", "applied", "failed"} else "unknown",
                "runtime_matches_applied": matches,
                "applied_at_iso": utc_iso(row["applied_at"]), "last_event": last_event,
            }
        except (sqlite3.Error, ValueError, TypeError, OverflowError, OSError):
            # Diagnostics must not break the effective runtime configuration or
            # expose database paths, malformed JSON, SQL or exception messages.
            return self.unavailable_snapshot()

    def close(self):
        with self.lock:
            self.db.close()

    def has_admin(self):
        with self.lock:
            return self.db.execute("SELECT 1 FROM admin_users WHERE disabled=0 LIMIT 1").fetchone() is not None

    @staticmethod
    def _password_hash(password, salt, parameters):
        if not isinstance(password, str) or len(password.encode()) > 1024:
            raise ValueError("contraseña demasiado larga")
        if not isinstance(parameters, dict) or not isinstance(salt, bytes) or not 16 <= len(salt) <= 64:
            raise ValueError("material de hash inválido")
        if (parameters.get("n") not in (32768, 131072) or parameters.get("r") != 8 or parameters.get("p") != 1 or not 64 * 1024 * 1024 <= parameters.get("maxmem", 0) <= 256 * 1024 * 1024):
            raise ValueError("parámetros de hash no soportados")
        return hashlib.scrypt(password.encode(), salt=salt, n=parameters["n"], r=parameters["r"], p=parameters["p"], maxmem=parameters["maxmem"])

    def create_admin(self, username, password):
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9._-]{3,64}", username) or not isinstance(password, str) or not 12 <= len(password) <= 1024 or len(password.encode()) > 1024:
            raise ValueError("usuario o contraseña no válidos")
        if Path(self.db_path).stat().st_mode & 0o077:
            raise ValueError("la base administrativa requiere permisos 0600")
        parameters = {"n": 131072, "r": 8, "p": 1, "maxmem": 256 * 1024 * 1024}
        salt = os.urandom(16)
        digest = self._password_hash(password, salt, parameters)
        now = time.time()
        with self.lock:
            try:
                self.db.execute("BEGIN IMMEDIATE")
                if self.db.execute("SELECT 1 FROM admin_users LIMIT 1").fetchone():
                    raise ValueError("ya existe una cuenta administrativa")
                self.db.execute("INSERT INTO admin_users(username,password_hash,salt,algorithm,parameters_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?)", (username, digest, salt, "scrypt", json.dumps(parameters), now, now))
                self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)", (now, "system", "admin_created", None, json.dumps({"username": username})))
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def verify_admin(self, username, password):
        if not isinstance(username, str) or not isinstance(password, str) or len(username) > 64 or len(password.encode()) > 1024:
            return None
        with self.lock:
            row = self.db.execute("SELECT * FROM admin_users WHERE username=? AND disabled=0", (username,)).fetchone()
        try:
            if not row:
                self._password_hash(password, b'\0' * 16, {"n":131072,"r":8,"p":1,"maxmem":256 * 1024 * 1024})
                return None
            if row["algorithm"] != "scrypt":
                return None
            parameters = json.loads(row["parameters_json"])
            digest = self._password_hash(password, row["salt"], parameters)
        except (ValueError, TypeError, KeyError):
            return None
        return {key:row[key] for key in ("user_id", "username", "credential_generation")} if hmac.compare_digest(digest, row["password_hash"]) else None

    def admin_identity(self, user_id):
        """Comprueba revocación en cada petición sin devolver material de hash."""
        with self.lock:
            row = self.db.execute("SELECT user_id,username,credential_generation FROM admin_users WHERE user_id=? AND disabled=0", (user_id,)).fetchone()
        return dict(row) if row else None

    def record_audit(self, actor, action, details):
        with self.lock:
            self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)", (time.time(), actor, action, None, json.dumps(details, sort_keys=True)))
            self.db.commit()
