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
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from uuid import uuid4

from .store import utc_iso
from .agent_protocol import (
    INVITATION_TTL_SECONDS,
    credential_digest,
    create_invitation_token,
    invitation_digest,
    parse_invitation_token,
    validate_fingerprint,
)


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
                if row and int(row[0]) not in (1, 2, 3, 4, 5):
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
            INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', '5');
            """)
            version = int(self.db.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0])
            if version not in (1, 2, 3, 4, 5):
                raise ValueError("versión administrativa no soportada")
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("""
                    CREATE TABLE IF NOT EXISTS agent_invitations (
                        invitation_id TEXT PRIMARY KEY,
                        token_hash TEXT NOT NULL UNIQUE,
                        cert_fingerprint TEXT NOT NULL,
                        created_by TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        expires_at REAL NOT NULL,
                        revoked_at REAL,
                        consumed_at REAL,
                        idempotency_hash TEXT,
                        credential_hash TEXT,
                        agent_id TEXT
                    )
                """)
                self.db.execute("CREATE INDEX IF NOT EXISTS agent_invitations_expiry ON agent_invitations(expires_at)")
                self.db.execute("""
                    CREATE TABLE IF NOT EXISTS agent_credentials (
                        agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id),
                        secret_hash TEXT NOT NULL UNIQUE,
                        created_at REAL NOT NULL,
                        revoked_at REAL
                    )
                """)
                self.db.execute("""
                    CREATE TABLE IF NOT EXISTS agent_runtime_revisions (
                        agent_id TEXT NOT NULL REFERENCES agents(agent_id),
                        revision INTEGER NOT NULL,
                        global_revision INTEGER,
                        status TEXT NOT NULL,
                        config_json TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        applied_at REAL,
                        error TEXT,
                        PRIMARY KEY(agent_id,revision)
                    )
                """)
                self.db.execute("""
                    CREATE TABLE IF NOT EXISTS agent_status (
                        agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id),
                        last_seen REAL,
                        reported_revision INTEGER,
                        protocol_version INTEGER,
                        capabilities_json TEXT NOT NULL DEFAULT '[]',
                        scan_status TEXT NOT NULL DEFAULT 'UNKNOWN'
                    )
                """)
                self.db.execute("UPDATE schema_meta SET value='5' WHERE key='schema_version'")
                self.db.execute(
                    "INSERT OR IGNORE INTO agents(agent_id,display_name,kind,created_at,enabled) VALUES ('local','Este servidor','local',?,1)",
                    (time.time(),),
                )
                if initial_config is not None and self.db.execute("SELECT 1 FROM config_revisions LIMIT 1").fetchone() is None:
                    now = time.time()
                    config = json.dumps(initial_config, sort_keys=True, separators=(",", ":"))
                    self.db.execute("INSERT INTO config_revisions(revision,status,config_json,created_at,applied_at) VALUES (1,'applied',?,?,?)", (config, now, now))
                    self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)", (now, "system", "configuration_bootstrapped", 1, json.dumps({"source": "effective_runtime_config"})))
                self._seed_agent_runtime_revisions(time.time())
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def create_invitation(self, actor, cert_fingerprint, now=None):
        """Persist a one-time invitation hash and return its bearer once."""
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 64:
            raise ValueError("invalid invitation actor")
        fingerprint = validate_fingerprint(cert_fingerprint)
        now = time.time() if now is None else float(now)
        token = create_invitation_token(fingerprint)
        invitation_id = str(uuid4())
        expires_at = now + INVITATION_TTL_SECONDS
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("""
                    INSERT INTO agent_invitations(invitation_id,token_hash,cert_fingerprint,created_by,created_at,expires_at)
                    VALUES (?,?,?,?,?,?)
                """, (invitation_id, invitation_digest(token), fingerprint, actor.strip(), now, expires_at))
                self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)",
                                (now, actor.strip(), "agent_invitation_created", None,
                                 json.dumps({"invitation_id": invitation_id, "expires_at": expires_at}, separators=(",", ":"))))
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
        return {"invitation_id": invitation_id, "token": token, "expires_at": expires_at,
                "expires_at_iso": utc_iso(expires_at), "cert_fingerprint": fingerprint}

    def revoke_invitation(self, invitation_id, actor, now=None):
        """Invalidate an unused invitation without exposing its token."""
        if not isinstance(invitation_id, str) or not isinstance(actor, str) or not actor:
            return False
        now = time.time() if now is None else float(now)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("UPDATE agent_invitations SET revoked_at=? WHERE invitation_id=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>? RETURNING invitation_id",
                                      (now, invitation_id, now)).fetchone()
                if row:
                    self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)",
                                    (now, actor, "agent_invitation_revoked", None,
                                     json.dumps({"invitation_id": invitation_id}, separators=(",", ":"))))
                self.db.commit()
                return row is not None
            except BaseException:
                self.db.rollback()
                raise

    def consume_invitation(self, token, idempotency_key, agent_secret_hash, display_name, now=None):
        """Consume an invitation once, allowing only an exact retry of enrollment."""
        parsed = parse_invitation_token(token)
        if not isinstance(idempotency_key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{22,128}", idempotency_key):
            raise ValueError("invalid enrollment idempotency key")
        if not isinstance(agent_secret_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", agent_secret_hash):
            raise ValueError("invalid credential digest")
        if not isinstance(display_name, str):
            raise ValueError("invalid agent name")
        display_name = display_name.strip()
        if not display_name or len(display_name) > 80 or any(ord(char) < 32 for char in display_name):
            raise ValueError("invalid agent name")
        token_hash = invitation_digest(token)
        idempotency_hash = hashlib.sha256(idempotency_key.encode("ascii")).hexdigest()
        now = time.time() if now is None else float(now)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                invite = self.db.execute("SELECT * FROM agent_invitations WHERE token_hash=?", (token_hash,)).fetchone()
                if not invite or invite["cert_fingerprint"] != parsed["cert_fingerprint"] or invite["revoked_at"] is not None:
                    self.db.rollback()
                    return None
                if invite["consumed_at"] is not None:
                    if (invite["idempotency_hash"] == idempotency_hash
                            and invite["credential_hash"] == agent_secret_hash):
                        agent = self.db.execute("SELECT agent_id,display_name,enabled FROM agents WHERE agent_id=? AND enabled=1",
                                                (invite["agent_id"],)).fetchone()
                        self.db.rollback()
                        if agent:
                            return {"agent_id": agent["agent_id"], "display_name": agent["display_name"],
                                    "enabled": bool(agent["enabled"]), "cert_fingerprint": parsed["cert_fingerprint"],
                                    "replayed": True}
                    self.db.rollback()
                    return None
                if now >= invite["expires_at"]:
                    self.db.rollback()
                    return None
                agent_id = "agent-" + uuid4().hex
                self.db.execute("INSERT INTO agents(agent_id,display_name,kind,created_at,enabled) VALUES (?,?, 'remote', ?,1)",
                                (agent_id, display_name, now))
                self.db.execute("INSERT INTO agent_credentials(agent_id,secret_hash,created_at) VALUES (?,?,?)",
                                (agent_id, agent_secret_hash, now))
                self._ensure_agent_runtime_config(agent_id, now)
                self.db.execute("UPDATE agent_invitations SET consumed_at=?,idempotency_hash=?,credential_hash=?,agent_id=? WHERE invitation_id=?",
                                (now, idempotency_hash, agent_secret_hash, agent_id, invite["invitation_id"]))
                self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)",
                                (now, "agent-enrollment", "agent_enrolled", None,
                                 json.dumps({"agent_id": agent_id, "invitation_id": invite["invitation_id"]}, separators=(",", ":"))))
                self.db.commit()
                return {"agent_id": agent_id, "display_name": display_name, "enabled": True,
                        "cert_fingerprint": parsed["cert_fingerprint"], "replayed": False}
            except BaseException:
                self.db.rollback()
                raise

    def authenticate_agent(self, secret):
        """Resolve an active remote agent from its bearer credential."""
        try:
            digest = credential_digest(secret)
        except ValueError:
            return None
        with self.lock:
            row = self.db.execute("""
                SELECT a.agent_id,a.display_name,a.kind,a.enabled,c.secret_hash
                FROM agent_credentials c JOIN agents a USING(agent_id)
                WHERE c.secret_hash=? AND c.revoked_at IS NULL AND a.enabled=1 AND a.kind='remote'
            """, (digest,)).fetchone()
        if not row or not secrets.compare_digest(row["secret_hash"], digest):
            return None
        return {"agent_id": row["agent_id"], "display_name": row["display_name"], "kind": row["kind"]}

    def revoke_agent(self, agent_id, actor, now=None):
        """Revoke a remote bearer and disable its catalog record atomically."""
        if not isinstance(agent_id, str) or not isinstance(actor, str) or not actor:
            return False
        now = time.time() if now is None else float(now)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                changed = self.db.execute("UPDATE agents SET enabled=0 WHERE agent_id=? AND kind='remote' AND enabled=1",
                                         (agent_id,)).rowcount
                if changed:
                    self.db.execute("UPDATE agent_credentials SET revoked_at=? WHERE agent_id=? AND revoked_at IS NULL",
                                    (now, agent_id))
                    self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)",
                                    (now, actor, "agent_revoked", None,
                                     json.dumps({"agent_id": agent_id}, separators=(",", ":"))))
                self.db.commit()
                return bool(changed)
            except BaseException:
                self.db.rollback()
                raise

    def rename_agent(self, agent_id, display_name, actor):
        """Rename an enrolled remote agent without changing its stable ID."""
        if (not isinstance(agent_id, str) or not isinstance(actor, str) or not actor
                or not isinstance(display_name, str)):
            return False
        display_name = display_name.strip()
        if not display_name or len(display_name) > 80 or any(ord(char) < 32 for char in display_name):
            raise ValueError("invalid agent name")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                changed = self.db.execute("UPDATE agents SET display_name=? WHERE agent_id=? AND kind='remote' AND enabled=1",
                                          (display_name, agent_id)).rowcount
                if changed:
                    self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)",
                                    (time.time(), actor, "agent_renamed", None,
                                     json.dumps({"agent_id": agent_id}, separators=(",", ":"))))
                self.db.commit()
                return bool(changed)
            except BaseException:
                self.db.rollback()
                raise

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

    def _agent_config_payload(self, scopes, global_workers, retention_seconds):
        return json.dumps({
            "scopes": [scope.public_dict() if hasattr(scope, "public_dict") else scope for scope in scopes],
            "global_workers": int(global_workers),
            "retention_seconds": int(retention_seconds),
        }, sort_keys=True, separators=(",", ":"))

    def _latest_applied_snapshot(self):
        row = self.db.execute("SELECT revision,config_json FROM config_revisions WHERE status='applied' ORDER BY revision DESC LIMIT 1").fetchone()
        if not row:
            return None, None
        try:
            value = json.loads(row["config_json"])
            if not isinstance(value, dict) or not isinstance(value.get("scopes"), list):
                return row["revision"], None
            from .config import RuntimeConfig
            runtime = RuntimeConfig.from_snapshot(value)
            return row["revision"], runtime
        except (ValueError, TypeError, json.JSONDecodeError):
            return row["revision"], None

    def _ensure_agent_runtime_config(self, agent_id, now=None):
        """Create a fail-safe empty config row for a newly enrolled agent."""
        now = time.time() if now is None else float(now)
        if self.db.execute("SELECT 1 FROM agent_runtime_revisions WHERE agent_id=? LIMIT 1", (agent_id,)).fetchone():
            return
        global_revision, runtime = self._latest_applied_snapshot()
        workers = runtime.global_workers if runtime else 48
        retention = runtime.retention_seconds if runtime else 900
        payload = self._agent_config_payload((), workers, retention)
        self.db.execute("""
            INSERT INTO agent_runtime_revisions(agent_id,revision,global_revision,status,config_json,created_at)
            VALUES (?,1,?,'pending',?,?)
        """, (agent_id, global_revision, payload, now))
        self.db.execute("INSERT OR IGNORE INTO agent_status(agent_id) VALUES (?)", (agent_id,))

    def _seed_agent_runtime_revisions(self, now):
        """Seed per-agent revisions from a recognized applied runtime, if any."""
        global_revision, runtime = self._latest_applied_snapshot()
        rows = self.db.execute("SELECT agent_id,kind FROM agents").fetchall()
        for agent in rows:
            if self.db.execute("SELECT 1 FROM agent_runtime_revisions WHERE agent_id=? LIMIT 1", (agent["agent_id"],)).fetchone():
                self.db.execute("INSERT OR IGNORE INTO agent_status(agent_id) VALUES (?)", (agent["agent_id"],))
                continue
            scopes = runtime.scopes_for(agent["agent_id"]) if runtime else ()
            workers = runtime.global_workers if runtime else 48
            retention = runtime.retention_seconds if runtime else 900
            payload = self._agent_config_payload(scopes, workers, retention)
            status = "applied" if runtime and agent["kind"] == "local" else "pending"
            applied_at = now if status == "applied" else None
            self.db.execute("""
                INSERT INTO agent_runtime_revisions(agent_id,revision,global_revision,status,config_json,created_at,applied_at)
                VALUES (?,1,?,?,?,?,?)
            """, (agent["agent_id"], global_revision, status, payload, now, applied_at))
            self.db.execute("INSERT OR IGNORE INTO agent_status(agent_id) VALUES (?)", (agent["agent_id"],))

    def get_agent_runtime_config(self, agent_id):
        """Return only the latest desired, allowlisted config for an agent."""
        with self.lock:
            row = self.db.execute("""
                SELECT revision,global_revision,status,config_json,created_at,applied_at,error
                FROM agent_runtime_revisions WHERE agent_id=? ORDER BY revision DESC LIMIT 1
            """, (agent_id,)).fetchone()
        if not row:
            return None
        try:
            config = json.loads(row["config_json"])
            if not isinstance(config, dict) or not isinstance(config.get("scopes"), list):
                return None
        except (TypeError, ValueError, json.JSONDecodeError):
            return None
        return {"agent_id": agent_id, "revision": row["revision"], "global_revision": row["global_revision"],
                "status": row["status"], "config": config, "created_at": row["created_at"],
                "applied_at": row["applied_at"], "error": row["error"]}

    def get_agent_control_config(self, agent_id):
        """Return a remote config only while its parent global revision is applied."""
        with self.lock:
            row = self.db.execute("""
                SELECT r.revision,r.global_revision,r.status,r.config_json,c.status AS global_status
                FROM agent_runtime_revisions r
                LEFT JOIN config_revisions c ON c.revision=r.global_revision
                WHERE r.agent_id=? ORDER BY r.revision DESC LIMIT 1
            """, (agent_id,)).fetchone()
            agent = self.db.execute("SELECT enabled,kind FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
        if (not row or not agent or not agent["enabled"] or agent["kind"] != "remote"
                or row["global_status"] != "applied" or row["status"] not in {"pending", "applied"}):
            return None
        try:
            config = json.loads(row["config_json"])
            if not isinstance(config, dict) or not isinstance(config.get("scopes"), list):
                return None
        except (TypeError, ValueError, json.JSONDecodeError):
            return None
        return {"agent_id": agent_id, "revision": row["revision"],
                "global_revision": row["global_revision"], "status": row["status"], "config": config}

    def get_agent_applied_config(self, agent_id):
        """Return only a remote revision confirmed by its heartbeat and global apply."""
        with self.lock:
            row = self.db.execute("""
                SELECT r.revision,r.global_revision,r.config_json,c.status AS global_status
                FROM agent_runtime_revisions r
                JOIN config_revisions c ON c.revision=r.global_revision
                JOIN agents a ON a.agent_id=r.agent_id AND a.enabled=1 AND a.kind='remote'
                WHERE r.agent_id=? AND r.status='applied'
                ORDER BY r.revision DESC LIMIT 1
            """, (agent_id,)).fetchone()
        if not row or row["global_status"] != "applied":
            return None
        try:
            config = json.loads(row["config_json"])
            if not isinstance(config, dict) or not isinstance(config.get("scopes"), list):
                return None
        except (TypeError, ValueError, json.JSONDecodeError):
            return None
        return {"agent_id": agent_id, "revision": row["revision"],
                "global_revision": row["global_revision"], "config": config}

    def get_agent_status(self, agent_id, now=None):
        """Return a bounded health/config summary using server receipt time."""
        now = time.time() if now is None else float(now)
        with self.lock:
            agent = self.db.execute("SELECT agent_id,display_name,kind,enabled FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
            if not agent:
                return None
            status = self.db.execute("SELECT * FROM agent_status WHERE agent_id=?", (agent_id,)).fetchone()
            desired = self.db.execute("SELECT MAX(revision) FROM agent_runtime_revisions WHERE agent_id=?", (agent_id,)).fetchone()[0]
            applied = self.db.execute("SELECT MAX(revision) FROM agent_runtime_revisions WHERE agent_id=? AND status='applied'", (agent_id,)).fetchone()[0]
        last_seen = status["last_seen"] if status else None
        enabled = bool(agent["enabled"])
        if not enabled:
            health = "DISABLED"
        elif last_seen is None:
            health = "NOT_CONNECTED"
        else:
            health = "STALE" if now - last_seen > 15 else "HEALTHY"
        try:
            capabilities = json.loads(status["capabilities_json"] or "[]") if status else []
        except (ValueError, TypeError):
            capabilities = []
        return {"agent_id": agent["agent_id"], "display_name": agent["display_name"],
                "kind": agent["kind"], "enabled": enabled, "last_seen": last_seen,
                "last_seen_iso": utc_iso(last_seen),
                "reported_revision": status["reported_revision"] if status else None,
                "desired_revision": desired, "applied_revision": applied, "health": health,
                "protocol_version": status["protocol_version"] if status else None,
                "capabilities": capabilities,
                "scan_status": status["scan_status"] if status else "UNKNOWN"}

    def record_agent_control(self, agent_id, reported_revision, protocol_version, capabilities, scan_status, now=None):
        """Record a real authenticated control heartbeat; never trust remote time."""
        if (not isinstance(reported_revision, int) or reported_revision < 1
                or not isinstance(protocol_version, int) or protocol_version < 1
                or not isinstance(capabilities, list) or len(capabilities) > 32
                or any(not isinstance(item, str) or not re.fullmatch(r"[a-z0-9_-]{1,32}", item) for item in capabilities)
                or scan_status not in {"HEALTHY", "SCANNING", "STARTING", "IDLE", "ERROR"}):
            return False
        now = time.time() if now is None else float(now)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                agent = self.db.execute("SELECT kind,enabled FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
                if not agent or agent["kind"] != "remote" or not agent["enabled"]:
                    self.db.rollback()
                    return False
                self.db.execute("""
                    INSERT INTO agent_status(agent_id,last_seen,reported_revision,protocol_version,capabilities_json,scan_status)
                    VALUES (?,?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET
                        last_seen=excluded.last_seen,reported_revision=excluded.reported_revision,
                        protocol_version=excluded.protocol_version,capabilities_json=excluded.capabilities_json,
                        scan_status=excluded.scan_status
                """, (agent_id, now, reported_revision, protocol_version,
                      json.dumps(sorted(set(capabilities)), separators=(",", ":")), scan_status))
                desired = self.db.execute("SELECT MAX(revision) FROM agent_runtime_revisions WHERE agent_id=?", (agent_id,)).fetchone()[0]
                if reported_revision == desired:
                    self.db.execute("UPDATE agent_runtime_revisions SET status='applied',applied_at=?,error=NULL WHERE agent_id=? AND revision=?",
                                    (now, agent_id, reported_revision))
                self.db.commit()
                return True
            except BaseException:
                self.db.rollback()
                raise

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

    def request_runtime_config(self, actor, config, expected_agent_id=None, expected_agent_revision=None):
        """Persists a validated desired runtime revision without applying it."""
        from .config import RuntimeConfig
        if not isinstance(config, RuntimeConfig) or not isinstance(actor, str) or not actor:
            raise ValueError("configuración runtime inválida")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if expected_agent_id is not None:
                    current_agent = self.db.execute(
                        "SELECT MAX(revision) FROM agent_runtime_revisions WHERE agent_id=?",
                        (expected_agent_id,),
                    ).fetchone()[0]
                    if current_agent != expected_agent_revision:
                        raise ValueError("agent configuration changed; reload before saving")
                known_agents = {row["agent_id"] for row in self.db.execute(
                    "SELECT agent_id FROM agents WHERE enabled=1"
                ).fetchall()}
                unknown_collectors = sorted({
                    scope.collector_id for scope in config.scopes
                    if scope.collector_id not in known_agents
                })
                if unknown_collectors:
                    raise ValueError("unknown collector: " + ", ".join(unknown_collectors))
                revision = self.db.execute("SELECT COALESCE(MAX(revision),0)+1 FROM config_revisions").fetchone()[0]
                if config.revision != revision:
                    config = RuntimeConfig(revision, config.scopes, config.global_workers, config.retention_seconds)
                payload = json.dumps(config.public_snapshot(), sort_keys=True, separators=(",", ":"))
                now = time.time()
                self.db.execute("INSERT INTO config_revisions(revision,status,config_json,created_at) VALUES (?,'pending',?,?)", (revision, payload, now))
                agents = self.db.execute("SELECT agent_id FROM agents").fetchall()
                for row in agents:
                    agent_id = row["agent_id"]
                    current_payload = self._agent_config_payload(config.scopes_for(agent_id), config.global_workers, config.retention_seconds)
                    latest = self.db.execute("SELECT revision,config_json,status FROM agent_runtime_revisions WHERE agent_id=? ORDER BY revision DESC LIMIT 1", (agent_id,)).fetchone()
                    if latest:
                        try:
                            unchanged = (latest["status"] != "failed"
                                         and json.loads(latest["config_json"]) == json.loads(current_payload))
                        except (ValueError, TypeError):
                            unchanged = False
                    else:
                        unchanged = False
                    if not unchanged:
                        agent_revision = (latest["revision"] + 1) if latest else 1
                        self.db.execute("""
                            INSERT INTO agent_runtime_revisions(agent_id,revision,global_revision,status,config_json,created_at)
                            VALUES (?,?,?,'pending',?,?)
                        """, (agent_id, agent_revision, revision, current_payload, now))
                        self.db.execute("INSERT OR IGNORE INTO agent_status(agent_id) VALUES (?)", (agent_id,))
                self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)", (now, actor, "configuration_requested", revision, json.dumps({"source":"runtime"})))
                self.db.commit()
                return revision
            except BaseException:
                self.db.rollback()
                raise

    def mark_config_applied(self, revision):
        """Marks a desired revision applied after RuntimeCoordinator swaps it."""
        with self.lock:
            now = time.time()
            updated = self.db.execute("UPDATE config_revisions SET status='applied',applied_at=?,error=NULL WHERE revision=? AND status='pending'", (now, revision))
            if updated.rowcount != 1:
                raise ValueError("revisión pendiente no encontrada")
            self.db.execute("UPDATE agent_runtime_revisions SET status='applied',applied_at=?,error=NULL WHERE agent_id='local' AND global_revision=? AND status='pending'", (now, revision))
            self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)", (now, "system", "configuration_applied", revision, "{}"))
            self.db.commit()

    def mark_config_failed(self, revision, code):
        """Records a bounded application failure without exposing internals."""
        if code not in {"invalid", "storage", "runtime"}:
            code = "runtime"
        with self.lock:
            now = time.time()
            self.db.execute("UPDATE config_revisions SET status='failed',error=? WHERE revision=? AND status='pending'", (code, revision))
            self.db.execute("UPDATE agent_runtime_revisions SET status='failed',error=? WHERE agent_id='local' AND global_revision=? AND status='pending'", (code, revision))
            self.db.execute("UPDATE agent_runtime_revisions SET status='failed',error=? WHERE agent_id!='local' AND global_revision=? AND status='pending'", (code, revision))
            self.db.execute("INSERT INTO audit_log(timestamp,actor,action,revision,details_json) VALUES (?,?,?,?,?)", (now, "system", "configuration_failed", revision, json.dumps({"code":code})))
            self.db.commit()

    def applied_runtime_config(self):
        """Returns the newest applied typed configuration, if it is one."""
        state, config = self.runtime_config_state("applied")
        return config if state == "valid" else None

    def runtime_config_state(self, which="applied"):
        """Classify persisted runtime before startup can migrate or schedule."""
        from .config import RuntimeConfig
        from .config import MonitorConfig
        if which not in ("applied", "desired"):
            raise ValueError("invalid runtime selection")
        with self.lock:
            order = "revision DESC"
            clause = "status='applied'" if which == "applied" else "1=1"
            row = self.db.execute(f"SELECT revision,status,config_json FROM config_revisions WHERE {clause} ORDER BY {order} LIMIT 1").fetchone()
        if not row:
            return "absent", None
        try:
            value = json.loads(row["config_json"])
            if not isinstance(value, dict):
                return "invalid", None
            try:
                return "valid", RuntimeConfig.from_snapshot(value)
            except (ValueError, TypeError):
                legacy_keys = {"read_only", "timestamp_storage", "network", "interface", "interval_seconds",
                    "timeout_seconds", "workers", "retention_seconds", "arp_discovery_interval_seconds",
                    "icmp_discovery_interval_seconds", "tcp_interval_seconds", "discovery_workers",
                    "tcp_discovery_workers", "discovery_tick_interval_seconds", "retry_delays_seconds", "tcp_ports"}
                if which == "applied" and set(value) == legacy_keys and value.get("read_only") is True and value.get("timestamp_storage") == "UTC":
                    legacy = MonitorConfig(value["network"], value["interval_seconds"], value["timeout_seconds"],
                        value["workers"], value["retention_seconds"], value["interface"],
                        value["arp_discovery_interval_seconds"], value["icmp_discovery_interval_seconds"],
                        value["tcp_interval_seconds"], value["discovery_workers"],
                        value["tcp_discovery_workers"], value["discovery_tick_interval_seconds"],
                        value["retry_delays_seconds"], value["tcp_ports"])
                    return "legacy", legacy
                return "invalid", None
        except (ValueError, TypeError, json.JSONDecodeError):
            return "invalid", None

    def latest_config_status(self):
        """Read revision state without parsing JSON, safe even when it is corrupt."""
        with self.lock:
            row = self.db.execute("SELECT status FROM config_revisions ORDER BY revision DESC LIMIT 1").fetchone()
        return row["status"] if row else "absent"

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
            if int(row["schema_version"]) not in (1, 2, 3, 4, 5) or row["desired_revision"] is None:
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
