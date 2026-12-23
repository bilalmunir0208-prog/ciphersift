from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent / "ciphersift.db"
PBKDF2_ITERATIONS = 260_000


def get_connection() -> sqlite3.Connection:
    """Open a SQLite connection configured with dict-like row access and foreign keys."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    """Create SQLite tables (users, sessions, scan_history) and migrate existing schema safely."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                tool_name TEXT NOT NULL,
                target_summary TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
            )
            """
        )

        # Safe migration for pre-existing scan_history tables without user_id
        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(scan_history)").fetchall()
        }
        if "user_id" not in columns:
            conn.execute("ALTER TABLE scan_history ADD COLUMN user_id INTEGER")

        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scan_history_created_at
            ON scan_history (created_at DESC)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scan_history_user_id
            ON scan_history (user_id)
            """
        )
        conn.commit()


# ---------------------------------------------------------------------------
# Password Hashing & User/Session Helpers (built-in hashlib.pbkdf2_hmac + secrets)
# ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored pbkdf2_sha256 hash in constant time."""
    try:
        scheme, iter_str, salt_hex, expected_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
    except (ValueError, TypeError):
        return False

    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
    )
    return hmac.compare_digest(derived, expected)


def _serialize_user(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "full_name": str(row["full_name"]),
        "email": str(row["email"]),
        "created_at": str(row["created_at"]),
    }


def get_user_by_email(email: str) -> sqlite3.Row | None:
    normalized = email.strip().lower()
    with get_connection() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (normalized,),
        ).fetchone()


def create_user(full_name: str, email: str, password: str) -> dict[str, Any]:
    """Create a new user account and return public user fields."""
    normalized_email = email.strip().lower()
    cleaned_name = full_name.strip()
    created_at = datetime.now(timezone.utc).isoformat()
    pw_hash = hash_password(password)

    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (cleaned_name, normalized_email, pw_hash, created_at),
        )
        user_id = cursor.lastrowid
        conn.commit()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    assert row is not None
    return _serialize_user(row)


def authenticate_user(email: str, password: str) -> dict[str, Any] | None:
    """Verify email + password and return public user fields if valid."""
    row = get_user_by_email(email)
    if row is None:
        return None
    if not verify_password(password, str(row["password_hash"])):
        return None
    return _serialize_user(row)


def create_session(user_id: int) -> str:
    """Create a cryptographically random bearer token for a user."""
    token = secrets.token_urlsafe(32)
    created_at = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
            (token, user_id, created_at),
        )
        conn.commit()
    return token


def get_user_by_token(token: str) -> dict[str, Any] | None:
    """Look up an active session token and return the associated user."""
    if not token:
        return None
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT u.id, u.full_name, u.email, u.created_at
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token = ?
            """,
            (token,),
        ).fetchone()
    if row is None:
        return None
    return _serialize_user(row)


def delete_session(token: str) -> bool:
    """Invalidate a session token."""
    if not token:
        return False
    with get_connection() as conn:
        cursor = conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()
        return cursor.rowcount > 0


# ---------------------------------------------------------------------------
# Scan History Helpers (per-user filtered + Guest support)
# ---------------------------------------------------------------------------


def _serialize_row(row: sqlite3.Row) -> dict[str, Any]:
    details_raw = row["details_json"]
    try:
        details_parsed = json.loads(details_raw)
    except (TypeError, json.JSONDecodeError):
        details_parsed = {}

    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "tool_name": row["tool_name"],
        "target_summary": row["target_summary"],
        "risk_score": row["risk_score"],
        "verdict": row["verdict"],
        "details_json": details_raw,
        "details": details_parsed,
        "created_at": row["created_at"],
    }


def insert_scan_record(
    *,
    tool_name: str,
    target_summary: str,
    risk_score: int,
    verdict: str,
    details: dict[str, Any],
    user_id: int | None = None,
) -> dict[str, Any]:
    """Insert a scan result into scan_history (with optional user_id) and return the stored record."""
    created_at = datetime.now(timezone.utc).isoformat()
    clamped_score = max(0, min(100, int(round(risk_score))))
    details_json = json.dumps(details, ensure_ascii=False)

    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_history (
                user_id,
                tool_name,
                target_summary,
                risk_score,
                verdict,
                details_json,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                tool_name,
                target_summary[:240],
                clamped_score,
                verdict,
                details_json,
                created_at,
            ),
        )
        record_id = cursor.lastrowid
        conn.commit()
        row = conn.execute(
            "SELECT * FROM scan_history WHERE id = ?",
            (record_id,),
        ).fetchone()

    if row is None:
        return {
            "id": record_id,
            "user_id": user_id,
            "tool_name": tool_name,
            "target_summary": target_summary[:240],
            "risk_score": clamped_score,
            "verdict": verdict,
            "details_json": details_json,
            "details": details,
            "created_at": created_at,
        }
    return _serialize_row(row)


def list_scan_records(
    limit: int = 100,
    tool_name: str | None = None,
    user_id: int | None = None,
) -> list[dict[str, Any]]:
    """Return scan history records filtered by user_id (or Guest records when user_id is None)."""
    safe_limit = max(1, min(500, int(limit)))
    with get_connection() as conn:
        if user_id is not None:
            if tool_name:
                rows = conn.execute(
                    """
                    SELECT * FROM scan_history
                    WHERE user_id = ? AND tool_name = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (user_id, tool_name, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM scan_history
                    WHERE user_id = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (user_id, safe_limit),
                ).fetchall()
        else:
            if tool_name:
                rows = conn.execute(
                    """
                    SELECT * FROM scan_history
                    WHERE user_id IS NULL AND tool_name = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (tool_name, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM scan_history
                    WHERE user_id IS NULL
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()

    return [_serialize_row(row) for row in rows]


def delete_scan_record(record_id: int, user_id: int | None = None) -> bool:
    """Delete a single scan record owned by user_id (or a Guest record if user_id is None)."""
    with get_connection() as conn:
        if user_id is not None:
            cursor = conn.execute(
                "DELETE FROM scan_history WHERE id = ? AND user_id = ?",
                (record_id, user_id),
            )
        else:
            cursor = conn.execute(
                "DELETE FROM scan_history WHERE id = ? AND user_id IS NULL",
                (record_id,),
            )
        conn.commit()
        return cursor.rowcount > 0


def clear_scan_records(user_id: int | None = None) -> int:
    """Delete scan records belonging to user_id (or Guest records if user_id is None)."""
    with get_connection() as conn:
        if user_id is not None:
            cursor = conn.execute(
                "DELETE FROM scan_history WHERE user_id = ?",
                (user_id,),
            )
        else:
            cursor = conn.execute("DELETE FROM scan_history WHERE user_id IS NULL")
        conn.commit()
        return int(cursor.rowcount)


def get_db_status() -> dict[str, Any]:
    """Return basic database health metrics."""
    exists = DB_PATH.exists()
    total_records = 0
    total_users = 0
    if exists:
        with get_connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM scan_history").fetchone()
            total_records = int(row["cnt"]) if row else 0
            u_row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            total_users = int(u_row["cnt"]) if u_row else 0
    return {
        "engine": "sqlite3",
        "path": str(DB_PATH),
        "connected": exists,
        "total_records": total_records,
        "total_users": total_users,
    }
