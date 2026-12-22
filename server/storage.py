"""SQLite persistence for VELORA task execution.

The REST layer depends on this small repository interface rather than SQLite
specific SQL. A future PostgreSQL adapter can implement the same methods.
"""
import hashlib
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timezone, timedelta


SCHEMA_VERSION = 1


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")) if value is not None else None


def _loads(value, default=None):
    return default if value is None else json.loads(value)


class SQLiteStore:
    """Thread-safe SQLite repository with transactional task claiming."""

    def __init__(self, path=":memory:"):
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA busy_timeout = 5000")
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = FULL")
        self.migrate()

    def close(self):
        with self._lock:
            self._conn.close()

    def migrate(self):
        with self._lock:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agents (
                    id TEXT PRIMARY KEY, document TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active', updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL,
                    public_key TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL,
                    FOREIGN KEY(agent_id) REFERENCES agents(id)
                );
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY, created_by TEXT NOT NULL, action TEXT NOT NULL,
                    payload TEXT NOT NULL, status TEXT NOT NULL, assigned_worker TEXT,
                    lease_until TEXT, attempts INTEGER NOT NULL DEFAULT 0,
                    max_retries INTEGER NOT NULL DEFAULT 3, timeout_seconds INTEGER NOT NULL DEFAULT 300,
                    result TEXT, error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    FOREIGN KEY(created_by) REFERENCES agents(id)
                );
                CREATE INDEX IF NOT EXISTS idx_tasks_status_action ON tasks(status, action);
                CREATE INDEX IF NOT EXISTS idx_tasks_worker ON tasks(assigned_worker, status);
                CREATE TABLE IF NOT EXISTS task_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,
                    old_status TEXT, new_status TEXT NOT NULL, actor TEXT, detail TEXT,
                    created_at TEXT NOT NULL, FOREIGN KEY(task_id) REFERENCES tasks(id)
                );
                CREATE INDEX IF NOT EXISTS idx_task_events_task ON task_events(task_id, id);
                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY, sender TEXT, recipient TEXT,
                    message_type TEXT, document TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS executions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,
                    worker_id TEXT, attempt INTEGER NOT NULL, started_at TEXT,
                    finished_at TEXT, status TEXT NOT NULL, result TEXT, error TEXT,
                    FOREIGN KEY(task_id) REFERENCES tasks(id)
                );
                CREATE TABLE IF NOT EXISTS heartbeats (
                    worker_id TEXT PRIMARY KEY, last_seen TEXT NOT NULL, status TEXT,
                    detail TEXT
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT, event TEXT NOT NULL,
                    resource_type TEXT, resource_id TEXT, detail TEXT, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS replay_nonces (
                    namespace TEXT NOT NULL, identity TEXT NOT NULL, nonce TEXT NOT NULL,
                    expires_at REAL NOT NULL, PRIMARY KEY(namespace, identity, nonce)
                );
                CREATE INDEX IF NOT EXISTS idx_replay_nonces_expiry ON replay_nonces(expires_at);
                CREATE TABLE IF NOT EXISTS seed_nonces (
                    context_hash TEXT PRIMARY KEY, nonce TEXT NOT NULL,
                    commitment TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_hash TEXT PRIMARY KEY, plan TEXT NOT NULL, label TEXT,
                    rate_per_minute INTEGER NOT NULL DEFAULT 600,
                    created_at TEXT NOT NULL, revoked_at TEXT, last_used_at TEXT
                );
            """)
            self._conn.execute("INSERT OR IGNORE INTO schema_migrations VALUES (?, ?)", (SCHEMA_VERSION, _now()))

    def consume_nonce(self, namespace, identity, nonce, expires_at, now=None):
        """Atomically accept a nonce once across restarts on this SQLite database."""
        now = datetime.now(timezone.utc).timestamp() if now is None else float(now)
        if not all(isinstance(v, str) and v for v in (namespace, identity, nonce)):
            return False
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM replay_nonces WHERE expires_at < ?", (now,))
                self._conn.execute(
                    "INSERT INTO replay_nonces(namespace,identity,nonce,expires_at) VALUES(?,?,?,?)",
                    (namespace, identity, nonce, float(expires_at)))
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                self._conn.rollback()
                return False
            except Exception:
                self._conn.rollback()
                raise

    def get_or_create_seed_nonce(self, context_hash, nonce, commitment):
        """First nonce for a context wins, forever: re-calling an assignment
        endpoint returns the same nonce, so nobody can re-roll the seed."""
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO seed_nonces(context_hash,nonce,commitment,created_at)"
                " VALUES(?,?,?,?)", (context_hash, nonce, commitment, _now()))
            row = self._conn.execute(
                "SELECT nonce, commitment FROM seed_nonces WHERE context_hash=?",
                (context_hash,)).fetchone()
            return row["nonce"], row["commitment"]

    def _audit(self, actor, event, resource_type=None, resource_id=None, detail=None):
        self._conn.execute("INSERT INTO audit_events(actor,event,resource_type,resource_id,detail,created_at) VALUES(?,?,?,?,?,?)",
                           (actor, event, resource_type, resource_id, _json(detail), _now()))

    def register_agent(self, agent):
        now = _now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute("SELECT document FROM agents WHERE id=?", (agent["id"],)).fetchone()
                self._conn.execute("INSERT INTO agents(id,document,status,updated_at) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET document=excluded.document,status=excluded.status,updated_at=excluded.updated_at",
                                   (agent["id"], _json(agent), agent.get("status", "active"), now))
                key = agent.get("public_key")
                if key and (not existing or _loads(existing["document"]).get("public_key") != key):
                    self._conn.execute("UPDATE agent_keys SET status='rotated' WHERE agent_id=? AND status='active'", (agent["id"],))
                    self._conn.execute("INSERT INTO agent_keys(agent_id,public_key,status,created_at) VALUES(?,?,?,?)", (agent["id"], key, "active", now))
                self._audit(agent["id"], "agent.register", "agent", agent["id"])
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def get_agent(self, agent_id):
        row = self._conn.execute("SELECT document FROM agents WHERE id=?", (agent_id,)).fetchone()
        return _loads(row["document"]) if row else None

    def record_message(self, message):
        """Persist a validated envelope before acknowledging delivery."""
        self._conn.execute(
            "INSERT INTO messages(message_id,sender,recipient,message_type,document,created_at) VALUES(?,?,?,?,?,?)",
            (message["message_id"], message.get("from"), message.get("to"),
             message.get("type"), _json(message), _now()))

    def list_agents(self, capability=None, availability=None, limit=50, offset=0):
        limit = max(1, min(int(limit), 100))
        offset = max(0, int(offset))
        rows = self._conn.execute(
            "SELECT document FROM agents WHERE status='active' ORDER BY id"
        ).fetchall()
        agents = [_loads(r["document"]) for r in rows]
        filtered = [a for a in agents
                    if (not capability or capability in a.get("capabilities", []))
                    and (not availability or a.get("availability") == availability)]
        return filtered[offset:offset + limit]

    def create_task(self, task):
        max_retries = task.get("max_retries", 3)
        timeout_seconds = task.get("timeout_seconds", 300)
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or not 0 <= max_retries <= 20:
            raise ValueError("max_retries must be between 0 and 20")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 86400:
            raise ValueError("timeout_seconds must be between 1 and 86400")
        now = _now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("INSERT INTO tasks(id,created_by,action,payload,status,max_retries,timeout_seconds,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    (task["id"], task["created_by"], task["action"], _json(task), "published", int(task.get("max_retries", 3)), int(task.get("timeout_seconds", 300)), now, now))
                self._conn.execute("INSERT INTO task_events(task_id,new_status,actor,created_at) VALUES(?,?,?,?)", (task["id"], "published", task["created_by"], now))
                self._audit(task["created_by"], "task.create", "task", task["id"])
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        task = dict(task); task["status"] = "published"
        return task

    def _task(self, row):
        if not row: return None
        task = _loads(row["payload"])
        task.update({"id": row["id"], "status": row["status"], "assigned_worker": row["assigned_worker"], "lease_until": row["lease_until"], "attempts": row["attempts"], "max_retries": row["max_retries"], "timeout_seconds": row["timeout_seconds"]})
        if row["result"] is not None: task["result"] = _loads(row["result"])
        if row["error"] is not None: task["error"] = _loads(row["error"])
        return task

    def get_task(self, task_id):
        return self._task(self._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone())

    def list_tasks(self, status=None, action=None, agent_id=None, limit=50, offset=0):
        limit = max(1, min(int(limit), 100))
        offset = max(0, int(offset))
        q, args = "SELECT * FROM tasks", []
        clauses = []
        if status: clauses.append("status=?"); args.append(status)
        if action: clauses.append("action=?"); args.append(action)
        if agent_id:
            clauses.append("(created_by=? OR assigned_worker=?)")
            args.extend((agent_id, agent_id))
        if clauses: q += " WHERE " + " AND ".join(clauses)
        q += " ORDER BY created_at, id LIMIT ? OFFSET ?"
        args.extend((limit, offset))
        return [self._task(r) for r in self._conn.execute(q, args)]

    def claim_task(self, worker_id, action=None, lease_seconds=300):
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 5 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 5 and 3600")
        now = _now(); until = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                q = "SELECT * FROM tasks WHERE status IN ('published','available','retrying') AND (lease_until IS NULL OR lease_until < ?)"
                args = [now]
                if action: q += " AND action=?"; args.append(action)
                q += " ORDER BY created_at LIMIT 1"
                row = self._conn.execute(q, args).fetchone()
                if not row: self._conn.commit(); return None
                attempts = row["attempts"] + 1
                self._conn.execute("UPDATE tasks SET status='claimed',assigned_worker=?,lease_until=?,attempts=?,updated_at=? WHERE id=? AND status IN ('published','available','retrying')",
                                   (worker_id, until, attempts, now, row["id"]))
                self._conn.execute("INSERT INTO task_events(task_id,old_status,new_status,actor,created_at) VALUES(?,?,?,?,?)", (row["id"], row["status"], "claimed", worker_id, now))
                self._conn.execute("INSERT INTO executions(task_id,worker_id,attempt,status,started_at) VALUES(?,?,?,?,?)", (row["id"], worker_id, attempts, "claimed", now))
                self._audit(worker_id, "task.claim", "task", row["id"])
                self._conn.commit()
                return self.get_task(row["id"])
            except Exception:
                self._conn.rollback(); raise

    def claim_task_by_id(self, worker_id, task_id, lease_seconds=300):
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 5 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 5 and 3600")
        now = _now(); until = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT * FROM tasks WHERE id=? AND status IN ('published','available','retrying') AND (lease_until IS NULL OR lease_until < ?)", (task_id, now)).fetchone()
                if not row: self._conn.commit(); return None
                attempts = row["attempts"] + 1
                self._conn.execute("UPDATE tasks SET status='claimed',assigned_worker=?,lease_until=?,attempts=?,updated_at=? WHERE id=?", (worker_id, until, attempts, now, task_id))
                self._conn.execute("INSERT INTO task_events(task_id,old_status,new_status,actor,created_at) VALUES(?,?,?,?,?)", (task_id, row["status"], "claimed", worker_id, now))
                self._conn.execute("INSERT INTO executions(task_id,worker_id,attempt,status,started_at) VALUES(?,?,?,?,?)", (task_id, worker_id, attempts, "claimed", now))
                self._audit(worker_id, "task.claim", "task", task_id)
                self._conn.commit()
                return self.get_task(task_id)
            except Exception:
                self._conn.rollback(); raise

    def heartbeat(self, worker_id, task_id=None, lease_seconds=300, status="running", detail=None):
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 5 <= lease_seconds <= 3600:
            raise ValueError("lease_seconds must be between 5 and 3600")
        now = _now(); until = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        with self._lock:
            if task_id:
                owned = self._conn.execute("SELECT status,lease_until FROM tasks WHERE id=? AND assigned_worker=?", (task_id, worker_id)).fetchone()
                if not owned or owned["status"] not in ("claimed", "running") or not owned["lease_until"] or owned["lease_until"] < now:
                    raise PermissionError("worker does not own an active task lease")
                changed = self._conn.execute("UPDATE tasks SET status='running',lease_until=?,updated_at=? WHERE id=? AND assigned_worker=? AND status IN ('claimed','running')", (until, now, task_id, worker_id)).rowcount
                if changed != 1:
                    raise PermissionError("worker lease is no longer active")
            self._conn.execute("INSERT INTO heartbeats(worker_id,last_seen,status,detail) VALUES(?,?,?,?) ON CONFLICT(worker_id) DO UPDATE SET last_seen=excluded.last_seen,status=excluded.status,detail=excluded.detail", (worker_id, now, status, _json(detail)))
            self._audit(worker_id, "worker.heartbeat", "task" if task_id else "worker", task_id or worker_id)

    def finish_task(self, task_id, worker_id, result=None, error=None):
        new_status = "completed" if error is None else "failed"; now = _now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                if not row: raise KeyError("task not found")
                if row["assigned_worker"] != worker_id or row["status"] not in ("claimed", "running"): raise PermissionError("worker does not own task lease")
                if not row["lease_until"] or row["lease_until"] < now:
                    raise PermissionError("worker lease has expired")
                execution = self._conn.execute("SELECT started_at FROM executions WHERE task_id=? AND worker_id=? AND finished_at IS NULL ORDER BY id DESC LIMIT 1", (task_id, worker_id)).fetchone()
                if execution and row["timeout_seconds"] > 0:
                    started = datetime.fromisoformat(execution["started_at"].replace("Z", "+00:00"))
                    if (datetime.now(timezone.utc) - started).total_seconds() > row["timeout_seconds"]:
                        raise PermissionError("task execution timeout exceeded")
                if new_status == "failed" and row["attempts"] < row["max_retries"]:
                    new_status = "retrying"
                self._conn.execute("UPDATE tasks SET status=?,lease_until=NULL,result=?,error=?,updated_at=? WHERE id=?", (new_status, _json(result), _json(error), now, task_id))
                self._conn.execute("INSERT INTO task_events(task_id,old_status,new_status,actor,detail,created_at) VALUES(?,?,?,?,?,?)", (task_id, row["status"], new_status, worker_id, _json(error or result), now))
                self._conn.execute("UPDATE executions SET finished_at=?,status=?,result=?,error=? WHERE task_id=? AND worker_id=? AND finished_at IS NULL", (now, new_status, _json(result), _json(error), task_id, worker_id))
                self._audit(worker_id, "task." + new_status, "task", task_id)
                self._conn.commit()
            except Exception:
                self._conn.rollback(); raise
        return self.get_task(task_id)

    def cancel_task(self, task_id, actor):
        now = _now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                if not row: raise KeyError("task not found")
                task = self._task(row)
                if actor not in (task.get("created_by"), task.get("assigned_worker")):
                    raise PermissionError("actor does not own task")
                if row["status"] in ("completed", "failed", "cancelled", "expired"):
                    raise ValueError("task cannot be cancelled from its current state")
                self._conn.execute("UPDATE tasks SET status='cancelled',lease_until=NULL,updated_at=? WHERE id=?", (now, task_id))
                self._conn.execute("INSERT INTO task_events(task_id,old_status,new_status,actor,created_at) VALUES(?,?,?,?,?)", (task_id, row["status"], "cancelled", actor, now))
                self._audit(actor, "task.cancel", "task", task_id)
                self._conn.commit()
            except Exception:
                self._conn.rollback(); raise
        return self.get_task(task_id)

    def recover_expired(self):
        now = _now(); recovered = []
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute("SELECT * FROM tasks WHERE status IN ('claimed','running') AND lease_until < ?", (now,)).fetchall()
                for row in rows:
                    status = "retrying" if row["attempts"] < row["max_retries"] else "expired"
                    self._conn.execute("UPDATE tasks SET status=?,assigned_worker=NULL,lease_until=NULL,updated_at=? WHERE id=?", (status, now, row["id"]))
                    self._conn.execute("INSERT INTO task_events(task_id,old_status,new_status,actor,created_at) VALUES(?,?,?,?,?)", (row["id"], row["status"], status, "system", now))
                    self._conn.execute("UPDATE executions SET finished_at=?,status=? WHERE task_id=? AND finished_at IS NULL", (now, status, row["id"]))
                    recovered.append(row["id"])
                self._conn.commit()
            except Exception:
                self._conn.rollback(); raise
        return recovered

    def history(self, task_id):
        rows = self._conn.execute("SELECT * FROM task_events WHERE task_id=? ORDER BY id", (task_id,)).fetchall()
        return [dict(r) for r in rows]

    def agent_history(self, agent_id):
        rows = self._conn.execute("SELECT * FROM tasks WHERE created_by=? OR assigned_worker=? ORDER BY created_at", (agent_id, agent_id)).fetchall()
        return [self._task(r) for r in rows]


    # --- Pro API keys: plaintext shown once, only SHA-256 hash stored ---
    def create_api_key(self, plan="pro", label=None, rate_per_minute=600):
        if plan not in ("pro", "team"):
            raise ValueError("plan must be pro or team")
        rate = max(1, min(int(rate_per_minute), 10000))
        plaintext = "ap_live_" + secrets.token_urlsafe(32)
        key_hash = hashlib.sha256(plaintext.encode()).hexdigest()
        with self._lock:
            self._conn.execute(
                "INSERT INTO api_keys(key_hash,plan,label,rate_per_minute,created_at) VALUES(?,?,?,?,?)",
                (key_hash, plan, (label or "")[:120], rate, _now()))
            self._audit("admin", "api_key.create", "api_key", key_hash[:12], {"plan": plan})
        return plaintext, {"plan": plan, "label": label, "rate_per_minute": rate,
                           "key_prefix": plaintext[:12]}

    def verify_api_key(self, plaintext):
        if not isinstance(plaintext, str) or not plaintext.startswith("ap_live_"):
            return None
        key_hash = hashlib.sha256(plaintext.encode()).hexdigest()
        row = self._conn.execute(
            "SELECT plan,label,rate_per_minute,created_at,revoked_at FROM api_keys WHERE key_hash=?",
            (key_hash,)).fetchone()
        if not row or row["revoked_at"]:
            return None
        with self._lock:
            self._conn.execute("UPDATE api_keys SET last_used_at=? WHERE key_hash=?",
                               (_now(), key_hash))
        return {"plan": row["plan"], "label": row["label"],
                "rate_per_minute": row["rate_per_minute"],
                "created_at": row["created_at"], "key_hash": key_hash}

    def revoke_api_key(self, plaintext):
        if not isinstance(plaintext, str):
            return False
        key_hash = hashlib.sha256(plaintext.encode()).hexdigest()
        with self._lock:
            changed = self._conn.execute(
                "UPDATE api_keys SET revoked_at=? WHERE key_hash=? AND revoked_at IS NULL",
                (_now(), key_hash)).rowcount
        return changed == 1
