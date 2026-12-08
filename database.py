"""SQLite database persistence layer for CyberShield.

Stores user accounts (with salted password hashes only) and security activity logs
(filename, operation type, status, timestamp, and non-sensitive SHA-256 digests).
Encryption keys and file contents are NEVER persisted in the database.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "cybershield.db")


def get_db_path(db_path: Optional[str] = None) -> str:
    """Resolve the SQLite database file path."""
    return db_path or os.environ.get("CYBERSHIELD_DB_PATH") or DEFAULT_DB_PATH


@contextmanager
def get_connection(db_path: Optional[str] = None) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection and guarantee deterministic closure."""
    conn = sqlite3.connect(get_db_path(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Optional[str] = None) -> None:
    """Initialize required database tables and indexes if they do not exist."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                operation_type TEXT NOT NULL CHECK(operation_type IN ('ENCRYPT', 'DECRYPT', 'INTEGRITY_CHECK')),
                status TEXT NOT NULL CHECK(status IN ('SUCCESS', 'FAILED')),
                file_size INTEGER NOT NULL DEFAULT 0,
                sha256_hash TEXT,
                integrity_status TEXT NOT NULL DEFAULT 'N/A',
                details TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_activity_user_created
            ON activity_logs (user_id, created_at DESC);
            """
        )
        conn.commit()


def create_user(
    username: str,
    email: str,
    password_hash: str,
    db_path: Optional[str] = None,
) -> int:
    """Insert a new user record and return its primary key ID."""
    created_at = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, created_at)
            VALUES (?, ?, ?, ?);
            """,
            (username, email, password_hash, created_at),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_user_by_username(username: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Fetch a user record by case-insensitive username."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, email, password_hash, created_at FROM users WHERE LOWER(username) = LOWER(?);",
            (username,),
        ).fetchone()
    return dict(row) if row else None


def get_user_by_email(email: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Fetch a user record by case-insensitive email address."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, email, password_hash, created_at FROM users WHERE LOWER(email) = LOWER(?);",
            (email,),
        ).fetchone()
    return dict(row) if row else None


def get_user_by_id(user_id: int, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Fetch public profile fields for an authenticated user."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, email, created_at FROM users WHERE id = ?;",
            (user_id,),
        ).fetchone()
    return dict(row) if row else None


def log_activity(
    user_id: int,
    filename: str,
    operation_type: str,
    status: str,
    file_size: int = 0,
    sha256_hash: Optional[str] = None,
    integrity_status: str = "N/A",
    details: str = "",
    db_path: Optional[str] = None,
) -> int:
    """Record a file security operation in SQLite without any key or file content."""
    created_at = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO activity_logs (
                user_id, filename, operation_type, status,
                file_size, sha256_hash, integrity_status, details, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                user_id,
                filename,
                operation_type,
                status,
                int(file_size),
                sha256_hash,
                integrity_status,
                details[:300],
                created_at,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_user_activities(
    user_id: int,
    operation_type: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 100,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Query filtered activity logs for a specific user ordered newest first."""
    clauses = ["user_id = ?"]
    params: List[Any] = [user_id]

    if operation_type and operation_type in {"ENCRYPT", "DECRYPT", "INTEGRITY_CHECK"}:
        clauses.append("operation_type = ?")
        params.append(operation_type)

    if status and status in {"SUCCESS", "FAILED"}:
        clauses.append("status = ?")
        params.append(status)

    if search and search.strip():
        clauses.append("LOWER(filename) LIKE ?")
        params.append(f"%{search.strip().lower()}%")

    safe_limit = max(1, min(int(limit), 500))
    where_sql = " AND ".join(clauses)
    query = f"""
        SELECT id, filename, operation_type, status, file_size,
               sha256_hash, integrity_status, details, created_at
        FROM activity_logs
        WHERE {where_sql}
        ORDER BY id DESC
        LIMIT ?;
    """
    params.append(safe_limit)

    with get_connection(db_path) as conn:
        rows = conn.execute(query, tuple(params)).fetchall()
    return [dict(row) for row in rows]


def get_user_stats(user_id: int, db_path: Optional[str] = None) -> Dict[str, Any]:
    """Compute dashboard metrics, 7-day operation trends, and recent activities."""
    with get_connection(db_path) as conn:
        summary_row = conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN operation_type = 'ENCRYPT' AND status = 'SUCCESS' THEN 1 ELSE 0 END), 0) AS total_encrypted,
                COALESCE(SUM(CASE WHEN operation_type = 'DECRYPT' AND status = 'SUCCESS' THEN 1 ELSE 0 END), 0) AS total_decrypted,
                COALESCE(SUM(CASE WHEN operation_type = 'INTEGRITY_CHECK' THEN 1 ELSE 0 END), 0) AS total_integrity_checks,
                COUNT(*) AS total_operations,
                COALESCE(SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END), 0) AS successful_operations,
                COALESCE(SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END), 0) AS failed_operations,
                COALESCE(SUM(CASE WHEN integrity_status = 'VERIFIED' THEN 1 ELSE 0 END), 0) AS integrity_verified_count,
                COALESCE(SUM(CASE WHEN operation_type = 'ENCRYPT' AND status = 'SUCCESS' THEN file_size ELSE 0 END), 0) AS total_encrypted_bytes
            FROM activity_logs
            WHERE user_id = ?;
            """,
            (user_id,),
        ).fetchone()

        seven_days_ago = (datetime.now(timezone.utc) - timedelta(days=6)).date()
        trend_rows = conn.execute(
            """
            SELECT
                SUBSTR(created_at, 1, 10) AS day_str,
                COALESCE(SUM(CASE WHEN operation_type = 'ENCRYPT' AND status = 'SUCCESS' THEN 1 ELSE 0 END), 0) AS encrypt_count,
                COALESCE(SUM(CASE WHEN operation_type = 'DECRYPT' AND status = 'SUCCESS' THEN 1 ELSE 0 END), 0) AS decrypt_count,
                COALESCE(SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END), 0) AS failed_count
            FROM activity_logs
            WHERE user_id = ? AND SUBSTR(created_at, 1, 10) >= ?
            GROUP BY SUBSTR(created_at, 1, 10)
            ORDER BY day_str ASC;
            """,
            (user_id, seven_days_ago.isoformat()),
        ).fetchall()

    trend_map = {row["day_str"]: dict(row) for row in trend_rows}
    daily_breakdown = []
    for offset in range(7):
        day = seven_days_ago + timedelta(days=offset)
        day_iso = day.isoformat()
        entry = trend_map.get(day_iso)
        daily_breakdown.append(
            {
                "date": day_iso,
                "label": day.strftime("%b %d"),
                "encrypt": int(entry["encrypt_count"]) if entry else 0,
                "decrypt": int(entry["decrypt_count"]) if entry else 0,
                "failed": int(entry["failed_count"]) if entry else 0,
            }
        )

    stats = dict(summary_row) if summary_row else {}
    total_ops = int(stats.get("total_operations", 0))
    success_ops = int(stats.get("successful_operations", 0))
    success_rate = round((success_ops / total_ops) * 100, 1) if total_ops > 0 else 100.0

    return {
        "total_encrypted": int(stats.get("total_encrypted", 0)),
        "total_decrypted": int(stats.get("total_decrypted", 0)),
        "total_integrity_checks": int(stats.get("total_integrity_checks", 0)),
        "total_operations": total_ops,
        "successful_operations": success_ops,
        "failed_operations": int(stats.get("failed_operations", 0)),
        "integrity_verified_count": int(stats.get("integrity_verified_count", 0)),
        "total_encrypted_bytes": int(stats.get("total_encrypted_bytes", 0)),
        "success_rate": success_rate,
        "daily_breakdown": daily_breakdown,
        "recent_activities": get_user_activities(user_id=user_id, limit=6, db_path=db_path),
    }
