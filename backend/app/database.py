
import hashlib
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta, timezone

DATABASE_PATH = Path(__file__).resolve().parent / "continuityproof.db"


def get_connection(database_path=None):
    if database_path is None:
        database_path = DATABASE_PATH

    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialize_database(database_path=None, admin_token=None):
    connection = get_connection(database_path)

    try:
        # Create users table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL DEFAULT 'user',
                token_hash TEXT NOT NULL,
                password_hash TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Add password_hash to existing databases if missing
        user_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        }

        if "password_hash" not in user_columns:
            connection.execute("""
                ALTER TABLE users
                ADD COLUMN password_hash TEXT
            """)

        if "token_expires_at" not in user_columns:
            connection.execute("""
                ALTER TABLE users
                ADD COLUMN token_expires_at TEXT
            """)

        # Create assets table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_name TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                hostname TEXT,
                operating_system TEXT,
                environment TEXT NOT NULL DEFAULT 'unknown',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Create evidence table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id INTEGER NOT NULL,
                collector TEXT NOT NULL,
                collection_type TEXT NOT NULL,
                status TEXT NOT NULL,
                collected_at TEXT NOT NULL,
                evidence_data TEXT NOT NULL,
                FOREIGN KEY (asset_id)
                    REFERENCES assets(id)
                    ON DELETE CASCADE
            )
        """)

        # Add owner_id to existing assets tables if missing
        asset_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(assets)"
            ).fetchall()
        }

        if "owner_id" not in asset_columns:
            connection.execute("""
                ALTER TABLE assets
                ADD COLUMN owner_id INTEGER REFERENCES users(id)
            """)

        # Create database indexes
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_evidence_asset_id
            ON evidence(asset_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_assets_owner_id
            ON assets(owner_id)
        """)

        # Create or update the admin user with token expiry
        if admin_token:
            token_hash = hashlib.sha256(
                admin_token.encode("utf-8")
            ).hexdigest()

            token_expires_at = (
                datetime.now(timezone.utc) + timedelta(hours=12)
            ).isoformat()

            connection.execute("""
                INSERT INTO users (
                    username,
                    role,
                    token_hash,
                    token_expires_at
                )
                VALUES ('admin', 'admin', ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    token_hash = excluded.token_hash,
                    token_expires_at = excluded.token_expires_at,
                    role = 'admin',
                    is_active = 1
            """, (token_hash, token_expires_at))

            admin = connection.execute(
                "SELECT id FROM users WHERE username = 'admin'"
            ).fetchone()

            connection.execute("""
                UPDATE assets
                SET owner_id = ?
                WHERE owner_id IS NULL
            """, (admin["id"],))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def save_evidence(
    asset_id,
    collector,
    collection_type,
    status,
    collected_at,
    evidence_data,
    database_path=None
):
    connection = get_connection(database_path)

    try:
        cursor = connection.execute(
            """
            INSERT INTO evidence (
                asset_id,
                collector,
                collection_type,
                status,
                collected_at,
                evidence_data
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                asset_id,
                collector,
                collection_type,
                status,
                collected_at,
                json.dumps(evidence_data)
            )
        )

        connection.commit()

        saved_evidence = connection.execute(
            "SELECT * FROM evidence WHERE id = ?",
            (cursor.lastrowid,)
        ).fetchone()

        return dict(saved_evidence)

    finally:
        connection.close()
