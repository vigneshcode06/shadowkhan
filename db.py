import os
import sqlite3
import threading
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "honeypot.db")


class DB:
    def __init__(self, path=DB_PATH):
        self.path = path
        self._lock = threading.Lock()
        self._shared_conn = None
        # For :memory: we must reuse a single connection, otherwise each
        # connection sees a separate empty database.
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
                    success INTEGER NOT NULL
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
                    command TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    username TEXT NOT NULL
                )
                """
            )
            conn.commit()
            self._close(conn)

    # --- fake users ---
    def list_users(self):
        with self._lock:
            conn = self._conn()
            rows = conn.execute("SELECT id, username, password, created_at FROM users ORDER BY id DESC").fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def add_user(self, username, password):
        username = (username or "").strip()
        password = (password or "").strip()
        if not username or not password:
            return False, "Username and password are required"
        with self._lock:
            conn = self._conn()
            try:
                conn.execute(
                    "INSERT INTO users (username, password, created_at) VALUES (?, ?, ?)",
                    (username, password, datetime.utcnow().isoformat(timespec="seconds") + "Z"),
                )
                conn.commit()
                return True, "User added"
            except sqlite3.IntegrityError:
                return False, "User already exists"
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
                "SELECT id FROM users WHERE username = ? AND password = ?", (username, password)
            ).fetchone()
            self._close(conn)
            return row is not None

    # --- logging ---
    def log_attempt(self, ip, username, password, success):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO auth_attempts (ts, ip, username, password, success) VALUES (?, ?, ?, ?, ?)",
                (datetime.utcnow().isoformat(timespec="seconds") + "Z", ip, username, password, 1 if success else 0),
            )
            conn.commit()
            self._close(conn)

    def log_command(self, ip, username, command):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO commands (ts, ip, username, command) VALUES (?, ?, ?, ?)",
                (datetime.utcnow().isoformat(timespec="seconds") + "Z", ip, username, command),
            )
            conn.commit()
            self._close(conn)

    def log_session_start(self, ip, username):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO sessions (ts, ip, username) VALUES (?, ?, ?)",
                (datetime.utcnow().isoformat(timespec="seconds") + "Z", ip, username),
            )
            conn.commit()
            self._close(conn)

    # --- queries for UI ---
    def list_attempts(self, limit=200):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT * FROM auth_attempts ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def list_commands(self, limit=200):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT * FROM commands ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def list_sessions(self, limit=200):
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            self._close(conn)
            return [dict(r) for r in rows]

    def stats(self):
        with self._lock:
            conn = self._conn()
            def one(q):
                r = conn.execute(q).fetchone()
                return r[0] if r else 0
            s = {
                "users": one("SELECT COUNT(*) FROM users"),
                "attempts": one("SELECT COUNT(*) FROM auth_attempts"),
                "successes": one("SELECT COUNT(*) FROM auth_attempts WHERE success=1"),
                "commands": one("SELECT COUNT(*) FROM commands"),
                "sessions": one("SELECT COUNT(*) FROM sessions"),
                "unique_ips": one("SELECT COUNT(DISTINCT ip) FROM auth_attempts"),
            }
            self._close(conn)
            return s

    def clear_logs(self):
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM auth_attempts")
            conn.execute("DELETE FROM commands")
            conn.execute("DELETE FROM sessions")
            conn.commit()
            self._close(conn)
