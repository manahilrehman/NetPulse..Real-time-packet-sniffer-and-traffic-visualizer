"""NetPulse Commercial Layer: Dual PostgreSQL (Supabase) & SQLite Persistence.

Automatically uses Supabase / PostgreSQL when ``DATABASE_URL`` (or
``SUPABASE_DB_URL``) is configured, and falls back to local SQLite
(``data/netpulse.db``) for zero-config local runs.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_IS_SERVERLESS_FS = bool(os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
DEFAULT_DB_PATH = Path("/tmp/netpulse.db") if _IS_SERVERLESS_FS else (_PROJECT_ROOT / "data" / "netpulse.db")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _to_iso(value: Any) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc).isoformat()
        return value.astimezone(timezone.utc).isoformat()
    return str(value)


def _parse_dt(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value
    raw = str(value).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    parsed = datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def _normalize_postgres_url(url: str) -> str:
    """Normalize postgres:// URLs and enforce SSL for hosted Supabase connections."""
    clean = url.strip()
    if clean.startswith("postgres://"):
        clean = "postgresql://" + clean[len("postgres://") :]
    if ("supabase.co" in clean or "supabase.com" in clean) and "sslmode=" not in clean:
        sep = "&" if "?" in clean else "?"
        clean = f"{clean}{sep}sslmode=require"
    return clean


def _hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return digest.hex(), salt.hex()


def _verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    """Constant-time verification of a plaintext password against stored PBKDF2 hash."""
    candidate_hash, _ = _hash_password(password, salt_hex=salt_hex)
    return secrets.compare_digest(candidate_hash, stored_hash)


class NetPulseDatabase:
    """Thread-safe store for users, auth tokens, and saved capture sessions."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        database_url: str | None = None,
    ) -> None:
        env_url = os.environ.get("DATABASE_URL") or os.environ.get("SUPABASE_DB_URL") or ""
        candidate_url = (database_url or ("" if db_path is not None else env_url)).strip()

        self.is_postgres = candidate_url.startswith(("postgres://", "postgresql://"))
        self.backend_type = "postgres" if self.is_postgres else "sqlite"
        self.database_url = _normalize_postgres_url(candidate_url) if self.is_postgres else ""

        if self.is_postgres:
            try:
                import psycopg  # type: ignore  # noqa: F401
                from psycopg.rows import dict_row  # type: ignore  # noqa: F401
            except ImportError as exc:
                raise RuntimeError(
                    "DATABASE_URL is set to PostgreSQL, but 'psycopg' is not installed. "
                    "Run: pip install psycopg[binary]"
                ) from exc
            self.db_path = DEFAULT_DB_PATH
        else:
            resolved = db_path or os.environ.get("NETPULSE_DB_PATH") or DEFAULT_DB_PATH
            self.db_path = Path(resolved)
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self._init_schema()

    def _sql(self, query: str) -> str:
        """Translate SQLite '?' placeholders to PostgreSQL '%s' when using Postgres."""
        return query.replace("?", "%s") if self.is_postgres else query

    @contextmanager
    def _connect(self):
        if self.is_postgres:
            import psycopg  # type: ignore
            from psycopg.rows import dict_row  # type: ignore

            conn = psycopg.connect(
                self.database_url,
                row_factory=dict_row,
                prepare_threshold=None,
                connect_timeout=10,
            )
            try:
                with conn:
                    yield conn
            finally:
                conn.close()
        else:
            conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            try:
                with conn:
                    yield conn
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            with self._connect() as conn:
                if self.is_postgres:
                    statements = [
                        """
                        CREATE TABLE IF NOT EXISTS public.users (
                            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                            name TEXT NOT NULL,
                            email TEXT NOT NULL UNIQUE,
                            password_hash TEXT NOT NULL,
                            salt TEXT NOT NULL,
                            plan TEXT NOT NULL DEFAULT 'free',
                            agent_token TEXT NOT NULL UNIQUE,
                            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                        )
                        """,
                        """
                        CREATE TABLE IF NOT EXISTS public.auth_tokens (
                            token TEXT PRIMARY KEY,
                            user_id BIGINT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
                            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                            expires_at TIMESTAMPTZ NOT NULL
                        )
                        """,
                        "CREATE INDEX IF NOT EXISTS idx_auth_tokens_user_id ON public.auth_tokens(user_id)",
                        """
                        CREATE TABLE IF NOT EXISTS public.capture_sessions (
                            id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                            user_id BIGINT REFERENCES public.users(id) ON DELETE CASCADE,
                            title TEXT NOT NULL,
                            mode TEXT NOT NULL,
                            interface_name TEXT,
                            total_packets INTEGER NOT NULL,
                            total_bytes BIGINT NOT NULL,
                            encrypted_pct DOUBLE PRECISION NOT NULL,
                            alert_count INTEGER NOT NULL,
                            health_score INTEGER NOT NULL,
                            health_grade TEXT NOT NULL,
                            stats_json TEXT NOT NULL,
                            alerts_json TEXT NOT NULL,
                            packets_json TEXT NOT NULL,
                            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                        )
                        """,
                        "CREATE INDEX IF NOT EXISTS idx_capture_sessions_user_id_id ON public.capture_sessions(user_id, id DESC)",
                    ]
                    for stmt in statements:
                        conn.execute(stmt)
                else:
                    conn.executescript(
                        """
                        CREATE TABLE IF NOT EXISTS users (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            name TEXT NOT NULL,
                            email TEXT NOT NULL UNIQUE,
                            password_hash TEXT NOT NULL,
                            salt TEXT NOT NULL,
                            plan TEXT NOT NULL DEFAULT 'free',
                            agent_token TEXT NOT NULL UNIQUE,
                            created_at TEXT NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS auth_tokens (
                            token TEXT PRIMARY KEY,
                            user_id INTEGER NOT NULL,
                            created_at TEXT NOT NULL,
                            expires_at TEXT NOT NULL,
                            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                        );

                        CREATE TABLE IF NOT EXISTS capture_sessions (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            user_id INTEGER,
                            title TEXT NOT NULL,
                            mode TEXT NOT NULL,
                            interface_name TEXT,
                            total_packets INTEGER NOT NULL,
                            total_bytes INTEGER NOT NULL,
                            encrypted_pct REAL NOT NULL,
                            alert_count INTEGER NOT NULL,
                            health_score INTEGER NOT NULL,
                            health_grade TEXT NOT NULL,
                            stats_json TEXT NOT NULL,
                            alerts_json TEXT NOT NULL,
                            packets_json TEXT NOT NULL,
                            created_at TEXT NOT NULL,
                            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                        );
                        """
                    )

    @staticmethod
    def _serialize_user(row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "name": str(row["name"]),
            "email": str(row["email"]),
            "plan": str(row["plan"]),
            "agent_token": str(row["agent_token"]),
            "created_at": _to_iso(row["created_at"]),
        }

    @staticmethod
    def _serialize_session_summary(row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "user_id": int(row["user_id"]) if row["user_id"] is not None else None,
            "title": str(row["title"]),
            "mode": str(row["mode"]),
            "interface_name": str(row["interface_name"]) if row["interface_name"] is not None else "N/A",
            "total_packets": int(row["total_packets"]),
            "total_bytes": int(row["total_bytes"]),
            "encrypted_pct": float(row["encrypted_pct"]),
            "alert_count": int(row["alert_count"]),
            "health_score": int(row["health_score"]),
            "health_grade": str(row["health_grade"]),
            "created_at": _to_iso(row["created_at"]),
        }

    def create_user(self, *, name: str, email: str, password: str) -> dict[str, Any]:
        """Register a new user account and generate a personal Agent Token."""
        clean_name = name.strip()
        clean_email = email.strip().lower()
        if len(clean_name) < 2:
            raise ValueError("Name must be at least 2 characters.")
        if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
            raise ValueError("Please enter a valid email address.")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters.")

        pw_hash, salt_hex = _hash_password(password)
        agent_token = f"np_agent_{secrets.token_urlsafe(20)}"
        now_iso = _utc_now_iso()

        with self._lock:
            with self._connect() as conn:
                existing = conn.execute(
                    self._sql("SELECT id FROM users WHERE email = ?"), (clean_email,)
                ).fetchone()
                if existing is not None:
                    raise ValueError("An account with this email already exists.")

                if self.is_postgres:
                    row = conn.execute(
                        self._sql(
                            """
                            INSERT INTO users (name, email, password_hash, salt, plan, agent_token, created_at)
                            VALUES (?, ?, ?, ?, 'free', ?, ?)
                            RETURNING *
                            """
                        ),
                        (clean_name, clean_email, pw_hash, salt_hex, agent_token, now_iso),
                    ).fetchone()
                else:
                    cur = conn.execute(
                        """
                        INSERT INTO users (name, email, password_hash, salt, plan, agent_token, created_at)
                        VALUES (?, ?, ?, ?, 'free', ?, ?)
                        """,
                        (clean_name, clean_email, pw_hash, salt_hex, agent_token, now_iso),
                    )
                    row = conn.execute(
                        "SELECT * FROM users WHERE id = ?", (cur.lastrowid,)
                    ).fetchone()
                assert row is not None
                return self._serialize_user(row)

    def authenticate_user(self, *, email: str, password: str) -> dict[str, Any] | None:
        """Verify email + password and return user profile if valid."""
        clean_email = email.strip().lower()
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    self._sql("SELECT * FROM users WHERE email = ?"), (clean_email,)
                ).fetchone()
        if row is None:
            return None
        if not _verify_password(password, str(row["password_hash"]), str(row["salt"])):
            return None
        return self._serialize_user(row)

    def create_auth_token(self, user_id: int, ttl_days: int = 7) -> str:
        """Issue and persist a session token for a logged-in user."""
        token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(days=ttl_days)
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    self._sql(
                        "INSERT INTO auth_tokens (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"
                    ),
                    (token, user_id, now.isoformat(), expires.isoformat()),
                )
        return token

    def get_user_by_token(self, token: str | None) -> dict[str, Any] | None:
        """Resolve an active session token to its user profile, pruning expired tokens."""
        if not token:
            return None
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    self._sql(
                        """
                        SELECT u.*, t.expires_at
                        FROM auth_tokens t
                        JOIN users u ON u.id = t.user_id
                        WHERE t.token = ?
                        """
                    ),
                    (token,),
                ).fetchone()
                if row is None:
                    return None
                expires_at = _parse_dt(row["expires_at"])
                if expires_at < datetime.now(timezone.utc):
                    conn.execute(
                        self._sql("DELETE FROM auth_tokens WHERE token = ?"), (token,)
                    )
                    return None
                return self._serialize_user(row)

    def revoke_auth_token(self, token: str | None) -> None:
        """Delete an auth session token on logout."""
        if not token:
            return
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    self._sql("DELETE FROM auth_tokens WHERE token = ?"), (token,)
                )

    def get_user_by_agent_token(self, agent_token: str | None) -> dict[str, Any] | None:
        """Validate a remote capture agent's API token."""
        if not agent_token:
            return None
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    self._sql("SELECT * FROM users WHERE agent_token = ?"),
                    (agent_token.strip(),),
                ).fetchone()
                return self._serialize_user(row) if row is not None else None

    def rotate_agent_token(self, user_id: int) -> dict[str, Any] | None:
        """Generate a fresh Agent Token for the given user."""
        new_token = f"np_agent_{secrets.token_urlsafe(20)}"
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    self._sql("UPDATE users SET agent_token = ? WHERE id = ?"),
                    (new_token, user_id),
                )
                row = conn.execute(
                    self._sql("SELECT * FROM users WHERE id = ?"), (user_id,)
                ).fetchone()
                return self._serialize_user(row) if row is not None else None

    def update_user_plan(self, user_id: int, plan: str) -> dict[str, Any] | None:
        """Switch a user's commercial subscription tier ('free' or 'pro')."""
        clean_plan = plan.strip().lower()
        if clean_plan not in ("free", "pro"):
            raise ValueError("Plan must be 'free' or 'pro'.")
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    self._sql("UPDATE users SET plan = ? WHERE id = ?"),
                    (clean_plan, user_id),
                )
                row = conn.execute(
                    self._sql("SELECT * FROM users WHERE id = ?"), (user_id,)
                ).fetchone()
                return self._serialize_user(row) if row is not None else None

    def save_capture_session(
        self,
        *,
        user_id: int | None,
        title: str,
        mode: str,
        interface_name: str | None,
        stats: dict[str, Any],
        alerts: list[dict[str, Any]],
        packets: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Persist a capture session snapshot into PostgreSQL or SQLite."""
        health = stats.get("security_health", {})
        clean_title = title.strip() or f"Session {datetime.now().strftime('%Y-%m-%d %H:%M')}"
        now_iso = _utc_now_iso()
        values = (
            user_id,
            clean_title,
            mode,
            interface_name or "N/A",
            int(stats.get("total_packets", 0)),
            int(stats.get("total_bytes", 0)),
            float(health.get("encrypted_pct", 0.0)),
            len(alerts),
            int(health.get("score", 100)),
            str(health.get("grade", "Ready")),
            json.dumps(stats),
            json.dumps(alerts),
            json.dumps(packets[-500:]),
            now_iso,
        )

        with self._lock:
            with self._connect() as conn:
                if self.is_postgres:
                    row = conn.execute(
                        self._sql(
                            """
                            INSERT INTO capture_sessions (
                                user_id, title, mode, interface_name,
                                total_packets, total_bytes, encrypted_pct,
                                alert_count, health_score, health_grade,
                                stats_json, alerts_json, packets_json, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            RETURNING id, user_id, title, mode, interface_name,
                                      total_packets, total_bytes, encrypted_pct,
                                      alert_count, health_score, health_grade, created_at
                            """
                        ),
                        values,
                    ).fetchone()
                else:
                    cur = conn.execute(
                        """
                        INSERT INTO capture_sessions (
                            user_id, title, mode, interface_name,
                            total_packets, total_bytes, encrypted_pct,
                            alert_count, health_score, health_grade,
                            stats_json, alerts_json, packets_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        values,
                    )
                    row = conn.execute(
                        """
                        SELECT id, user_id, title, mode, interface_name,
                               total_packets, total_bytes, encrypted_pct,
                               alert_count, health_score, health_grade, created_at
                        FROM capture_sessions WHERE id = ?
                        """,
                        (cur.lastrowid,),
                    ).fetchone()
                assert row is not None
                return self._serialize_session_summary(row)

    def list_capture_sessions(self, *, user_id: int | None, limit: int = 50) -> list[dict[str, Any]]:
        """List saved capture session summaries for a user (or guest sessions when unauthenticated)."""
        with self._lock:
            with self._connect() as conn:
                if user_id is not None:
                    rows = conn.execute(
                        self._sql(
                            """
                            SELECT id, user_id, title, mode, interface_name,
                                   total_packets, total_bytes, encrypted_pct,
                                   alert_count, health_score, health_grade, created_at
                            FROM capture_sessions
                            WHERE user_id = ?
                            ORDER BY id DESC
                            LIMIT ?
                            """
                        ),
                        (user_id, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        self._sql(
                            """
                            SELECT id, user_id, title, mode, interface_name,
                                   total_packets, total_bytes, encrypted_pct,
                                   alert_count, health_score, health_grade, created_at
                            FROM capture_sessions
                            WHERE user_id IS NULL
                            ORDER BY id DESC
                            LIMIT ?
                            """
                        ),
                        (limit,),
                    ).fetchall()
                return [self._serialize_session_summary(r) for r in rows]

    def get_capture_session(self, session_id: int, *, user_id: int | None) -> dict[str, Any] | None:
        """Fetch a saved capture session if owned by user_id (or guest if user_id is None)."""
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    self._sql("SELECT * FROM capture_sessions WHERE id = ?"), (session_id,)
                ).fetchone()
        if row is None:
            return None
        owner_id = row["user_id"]
        if owner_id is not None and int(owner_id) != user_id:
            return None
        summary = self._serialize_session_summary(row)
        summary["stats"] = json.loads(str(row["stats_json"]))
        summary["alerts"] = json.loads(str(row["alerts_json"]))
        summary["packets"] = json.loads(str(row["packets_json"]))
        return summary

    def delete_capture_session(self, session_id: int, *, user_id: int | None) -> bool:
        """Delete a saved capture session if owned by the requester."""
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    self._sql("SELECT user_id FROM capture_sessions WHERE id = ?"), (session_id,)
                ).fetchone()
                if row is None:
                    return False
                if row["user_id"] is not None and int(row["user_id"]) != user_id:
                    return False
                conn.execute(
                    self._sql("DELETE FROM capture_sessions WHERE id = ?"), (session_id,)
                )
                return True
