import os
import sqlite3
import threading
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "honeypot.db")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class DB:
    def __init__(self, path=DB_PATH):
        self.path = path
        self._lock = threading.Lock()
        self._shared_conn = None
        if path == ":memory:":
            self._shared_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._shared_conn.row_factory = sqlite3.Row
        self._init()

    def _conn(self):
        if self._shared_conn is not None:
            return self._shared_conn
        conn = sqlite3.connect(self.path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _close(self, conn):
        if self._shared_conn is None:
            conn.close()

    def _init(self):
        with self._lock:
            conn = self._conn()
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password TEXT NOT NULL,
                    port INTEGER,
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    username TEXT NOT NULL,
                    password TEXT NOT NULL,
                    success INTEGER NOT NULL,
                    user_id INTEGER
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS commands (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    username TEXT NOT NULL,
                    command TEXT NOT NULL,
                    user_id INTEGER
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    username TEXT NOT NULL,
                    user_id INTEGER,
                    ended_ts TEXT,
                    duration_seconds INTEGER
                )
                """
            )
            self._migrate(cur)
            conn.commit()
            self._close(conn)

    def _migrate(self, cur):
        def columns(table):
            cur.execute(f"PRAGMA table_info({table})")
            return {row[1] for row in cur.fetchall()}

        uc = columns("users")
        if "port" not in uc:
            cur.execute("ALTER TABLE users ADD COLUMN port INTEGER")

        for table in ("auth_attempts", "commands", "sessions"):
            tc = columns(table)
            if "user_id" not in tc:
                cur.execute(f"ALTER TABLE {table} ADD COLUMN user_id INTEGER")

        sc = columns("sessions")
        if "ended_ts" not in sc:
            cur.execute("ALTER TABLE sessions ADD COLUMN ended_ts TEXT")
        if "duration_seconds" not in sc:
            cur.execute("ALTER TABLE sessions ADD COLUMN duration_seconds INTEGER")

    # --- fake users ---
    def list_users(self):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT id, username, password, port, created_at FROM users ORDER BY id DESC"
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def list_users_with_stats(self):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                """
                SELECT u.id, u.username, u.password, u.port, u.created_at,
                    (SELECT COUNT(*) FROM auth_attempts a WHERE a.user_id = u.id) AS attempts,
                    (SELECT COUNT(*) FROM auth_attempts a WHERE a.user_id = u.id AND a.success = 1) AS successes,
                    (SELECT COUNT(*) FROM commands c WHERE c.user_id = u.id) AS commands,
                    (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id) AS sessions,
                    (SELECT COALESCE(SUM(s.duration_seconds), 0) FROM sessions s WHERE s.user_id = u.id) AS total_seconds,
                    (SELECT MAX(a.ts) FROM auth_attempts a WHERE a.user_id = u.id) AS last_seen
                FROM users u
                ORDER BY u.id DESC
                """
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def get_user(self, user_id):
        with self._lock:
            conn = self._conn()
            row = conn.execute(
                "SELECT id, username, password, port, created_at FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            self._close(conn)
            return dict(row) if row else None

    def get_user_by_port(self, port):
        with self._lock:
            conn = self._conn()
            row = conn.execute("SELECT * FROM users WHERE port = ?", (port,)).fetchone()
            self._close(conn)
            return dict(row) if row else None

    def add_user(self, username, password, port):
        username = (username or "").strip()
        password = (password or "").strip()
        if not username or not password:
            return False, "Username and password are required"
        try:
            port = int(port)
            if not (1 <= port <= 65535):
                raise ValueError
        except (TypeError, ValueError):
            return False, "Port must be a number between 1 and 65535"

        with self._lock:
            conn = self._conn()
            try:
                exists = conn.execute("SELECT 1 FROM users WHERE port = ?", (port,)).fetchone()
                if exists:
                    return False, f"Port {port} is already used by another fake user"
                conn.execute(
                    "INSERT INTO users (username, password, port, created_at) VALUES (?, ?, ?, ?)",
                    (username, password, port, _now()),
                )
                conn.commit()
                return True, "User created"
            except sqlite3.IntegrityError:
                return False, "Username already exists"
            finally:
                self._close(conn)

    def set_user_port(self, user_id, port):
        try:
            port = int(port)
            if not (1 <= port <= 65535):
                raise ValueError
        except (TypeError, ValueError):
            return False, "Port must be a number between 1 and 65535"
        with self._lock:
            conn = self._conn()
            try:
                clash = conn.execute(
                    "SELECT id FROM users WHERE port = ? AND id != ?", (port, user_id)
                ).fetchone()
                if clash:
                    return False, f"Port {port} is already used by another fake user"
                conn.execute("UPDATE users SET port = ? WHERE id = ?", (port, user_id))
                conn.commit()
                return True, "Port saved"
            finally:
                self._close(conn)

    def delete_user(self, user_id):
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            conn.commit()
            self._close(conn)

    def check_credentials(self, username, password):
        with self._lock:
            conn = self._conn()
            row = conn.execute(
                "SELECT id FROM users WHERE username = ? AND password = ?",
                (username, password),
            ).fetchone()
            self._close(conn)
            return row is not None

    # --- logging ---
    def log_attempt(self, ip, username, password, success, user_id=None):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO auth_attempts (ts, ip, username, password, success, user_id) VALUES (?, ?, ?, ?, ?, ?)",
                (_now(), ip, username, password, 1 if success else 0, user_id),
            )
            conn.commit()
            self._close(conn)

    def log_command(self, ip, username, command, user_id=None):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO commands (ts, ip, username, command, user_id) VALUES (?, ?, ?, ?, ?)",
                (_now(), ip, username, command, user_id),
            )
            conn.commit()
            self._close(conn)

    def log_session_start(self, ip, username, user_id=None):
        with self._lock:
            conn = self._conn()
            cur = conn.execute(
                "INSERT INTO sessions (ts, ip, username, user_id) VALUES (?, ?, ?, ?)",
                (_now(), ip, username, user_id),
            )
            conn.commit()
            session_id = cur.lastrowid
            self._close(conn)
            return session_id

    def log_session_end(self, session_id):
        with self._lock:
            conn = self._conn()
            row = conn.execute("SELECT ts FROM sessions WHERE id = ?", (session_id,)).fetchone()
            if not row:
                self._close(conn)
                return
            try:
                start = datetime.fromisoformat(row["ts"].replace("Z", "+00:00"))
                duration = max(0, int((datetime.now(timezone.utc) - start).total_seconds()))
            except Exception:
                duration = 0
            conn.execute(
                "UPDATE sessions SET ended_ts = ?, duration_seconds = ? WHERE id = ?",
                (_now(), duration, session_id),
            )
            conn.commit()
            self._close(conn)

    # --- global queries for logs page ---
    def list_attempts(self, limit=300):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT * FROM auth_attempts ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def list_commands(self, limit=300):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT * FROM commands ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def list_sessions(self, limit=300):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    # --- per-user queries ---
    def user_summary(self, user_id):
        with self._lock:
            conn = self._conn()
            row = conn.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM auth_attempts WHERE user_id = ?) AS attempts,
                    (SELECT COUNT(*) FROM auth_attempts WHERE user_id = ? AND success = 1) AS successes,
                    (SELECT COUNT(*) FROM commands WHERE user_id = ?) AS commands,
                    (SELECT COUNT(*) FROM sessions WHERE user_id = ?) AS sessions,
                    (SELECT COUNT(DISTINCT ip) FROM auth_attempts WHERE user_id = ?) AS unique_ips,
                    (SELECT COALESCE(SUM(duration_seconds), 0) FROM sessions WHERE user_id = ?) AS total_seconds,
                    (SELECT COUNT(DISTINCT ip) FROM sessions WHERE user_id = ?) AS session_ips
                """,
                (user_id,) * 7,
            ).fetchone()
            self._close(conn)
            return dict(row) if row else {}

    def list_attempts_for_user(self, user_id, limit=300):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT * FROM auth_attempts WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def list_commands_for_user(self, user_id, limit=300):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT * FROM commands WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def list_sessions_for_user(self, user_id, limit=300):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT * FROM sessions WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def clear_logs(self):
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM auth_attempts")
            conn.execute("DELETE FROM commands")
            conn.execute("DELETE FROM sessions")
            conn.commit()
            self._close(conn)

    def clear_user_logs(self, user_id):
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM auth_attempts WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM commands WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            conn.commit()
            self._close(conn)
