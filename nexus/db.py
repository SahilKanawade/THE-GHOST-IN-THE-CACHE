import hashlib
import os
import secrets
import sqlite3
import time


STAGE_SESSION = 1 << 0
STAGE_MANIFEST = 1 << 1
STAGE_AUDIT = 1 << 2
STAGE_KEY_POISONED = 1 << 3
STAGE_VAULT_CLAIMED = 1 << 4


def get_connection(db_path: str) -> sqlite3.Connection:
    directory = os.path.dirname(db_path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: str) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                edge_nonce TEXT NOT NULL,
                stage_mask INTEGER NOT NULL DEFAULT 1,
                manifest_scope TEXT NOT NULL,
                audit_scope TEXT NOT NULL,
                key_kid TEXT NOT NULL,
                key_seed TEXT NOT NULL,
                vault_nonce TEXT NOT NULL,
                manifest_digest TEXT NOT NULL,
                audit_digest TEXT NOT NULL,
                claim_used INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        conn.commit()


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def create_session(db_path: str) -> dict:
    now = int(time.time())
    session_id = secrets.token_hex(16)
    edge_nonce = secrets.token_hex(8)
    manifest_scope = f"edge-{secrets.token_hex(4)}"
    audit_scope = f"audit-{secrets.token_hex(4)}"
    key_kid = f"nx-{secrets.token_hex(4)}"
    key_seed = secrets.token_hex(24)
    vault_nonce = secrets.token_hex(12)

    manifest_digest = _sha256_hex(f"manifest:{session_id}:{manifest_scope}:{edge_nonce}")
    audit_digest = _sha256_hex(f"audit:{session_id}:{audit_scope}:{key_kid}")

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO sessions (
                session_id, edge_nonce, stage_mask, manifest_scope,
                audit_scope, key_kid, key_seed, vault_nonce,
                manifest_digest, audit_digest, claim_used, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                session_id,
                edge_nonce,
                STAGE_SESSION,
                manifest_scope,
                audit_scope,
                key_kid,
                key_seed,
                vault_nonce,
                manifest_digest,
                audit_digest,
                now,
                now,
            ),
        )
        conn.commit()

    return get_session(db_path, session_id)


def get_session(db_path: str, session_id: str) -> dict | None:
    if not session_id:
        return None
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
    return dict(row) if row else None


def mark_stage(db_path: str, session_id: str, stage_bit: int) -> None:
    now = int(time.time())
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE sessions
            SET stage_mask = stage_mask | ?, updated_at = ?
            WHERE session_id = ?
            """,
            (stage_bit, now, session_id),
        )
        conn.commit()


def mark_claim_used(db_path: str, session_id: str) -> bool:
    """Atomically mark a session's vault claim as consumed (single-use)."""
    now = int(time.time())
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            UPDATE sessions
            SET claim_used = 1, stage_mask = stage_mask | ?, updated_at = ?
            WHERE session_id = ? AND claim_used = 0
            """,
            (STAGE_VAULT_CLAIMED, now, session_id),
        )
        conn.commit()
        return cursor.rowcount == 1


def record_event(db_path: str, session_id: str, event_type: str, detail: str) -> None:
    now = int(time.time())
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_events (session_id, event_type, detail, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (session_id, event_type[:64], detail[:256], now),
        )
        conn.commit()
