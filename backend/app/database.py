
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

        # Create organisations table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS organisations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                created_by INTEGER REFERENCES users(id),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Create organisation memberships table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS organisation_memberships (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                organisation_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                role TEXT NOT NULL DEFAULT 'member'
                    CHECK (role IN ('org_admin', 'member')),
                status TEXT NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'suspended')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (organisation_id)
                    REFERENCES organisations(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id)
                    REFERENCES users(id) ON DELETE CASCADE,
                UNIQUE (organisation_id, user_id)
            )
        """)

        # Create organisation invitations table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS organisation_invitations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                organisation_id INTEGER NOT NULL,
                invited_username TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL DEFAULT 'member'
                    CHECK (role IN ('org_admin', 'member')),
                expires_at TEXT NOT NULL,
                created_by INTEGER NOT NULL,
                accepted_at TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (organisation_id)
                    REFERENCES organisations(id) ON DELETE CASCADE,
                FOREIGN KEY (created_by)
                    REFERENCES users(id)
            )
        """)

        # Add organisation_id to existing assets tables if missing
        asset_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(assets)"
            ).fetchall()
        }

        if "organisation_id" not in asset_columns:
            connection.execute("""
                ALTER TABLE assets
                ADD COLUMN organisation_id INTEGER
                    REFERENCES organisations(id)
            """)

        # Create organisation indexes
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_memberships_user
            ON organisation_memberships(user_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_memberships_organisation
            ON organisation_memberships(organisation_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_assets_organisation
            ON assets(organisation_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_invitations_organisation
            ON organisation_invitations(organisation_id)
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

        # Migrate existing users into separate organisations
        existing_users = connection.execute("""
            SELECT id, username, is_active
            FROM users
        """).fetchall()

        for existing_user in existing_users:
            user_id = existing_user["id"]

            membership = connection.execute("""
                SELECT organisation_id
                FROM organisation_memberships
                WHERE user_id = ?
                ORDER BY id
                LIMIT 1
            """, (user_id,)).fetchone()

            if membership is None:
                cursor = connection.execute("""
                    INSERT INTO organisations (
                        name,
                        created_by
                    )
                    VALUES (?, ?)
                """, (
                    f"{existing_user['username']} Organisation",
                    user_id
                ))

                organisation_id = cursor.lastrowid

                membership_status = (
                    "active"
                    if existing_user["is_active"]
                    else "suspended"
                )

                connection.execute("""
                    INSERT INTO organisation_memberships (
                        organisation_id,
                        user_id,
                        role,
                        status
                    )
                    VALUES (?, ?, 'org_admin', ?)
                """, (
                    organisation_id,
                    user_id,
                    membership_status
                ))
            else:
                organisation_id = membership["organisation_id"]

            # Preserve existing asset ownership during migration
            connection.execute("""
                UPDATE assets
                SET organisation_id = ?
                WHERE owner_id = ?
                AND organisation_id IS NULL
            """, (organisation_id, user_id))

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
