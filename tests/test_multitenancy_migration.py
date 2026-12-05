
import sqlite3

from backend.app.database import initialize_database


def test_migration_creates_users_table_and_preserves_existing_records(tmp_path):
    database_path = tmp_path / "migration_test.db"

    connection = sqlite3.connect(database_path)

    connection.execute("""
        CREATE TABLE assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_name TEXT NOT NULL,
            asset_type TEXT NOT NULL,
            hostname TEXT,
            operating_system TEXT,
            environment TEXT NOT NULL DEFAULT 'unknown',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.execute("""
        CREATE TABLE evidence (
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

    connection.execute("""
        INSERT INTO assets (
            asset_name, asset_type, hostname,
            operating_system, environment
        )
        VALUES (
            'NovaSol Domain Controller',
            'Active Directory',
            'NS-DC01',
            'Windows Server 2022',
            'production'
        )
    """)

    for number in range(3):
        connection.execute("""
            INSERT INTO evidence (
                asset_id, collector, collection_type,
                status, collected_at, evidence_data
            )
            VALUES (1, 'test', 'system', 'success',
                    '2026-12-02T08:00:00', '{}')
        """)

    connection.commit()
    connection.close()

    initialize_database(database_path, admin_token="test-admin-token")

    connection = sqlite3.connect(database_path)

    tables = connection.execute("""
        SELECT name FROM sqlite_master
        WHERE type = 'table'
    """).fetchall()

    asset_columns = connection.execute(
        "PRAGMA table_info(assets)"
    ).fetchall()

    evidence_count = connection.execute(
        "SELECT COUNT(*) FROM evidence"
    ).fetchone()[0]

    asset_count = connection.execute(
        "SELECT COUNT(*) FROM assets"
    ).fetchone()[0]

    admin = connection.execute("""
        SELECT id, username, role, token_hash
        FROM users
        WHERE username = 'admin'
    """).fetchone()

    asset_owner = connection.execute("""
        SELECT owner_id FROM assets WHERE id = 1
    """).fetchone()

    connection.close()

    assert ('users',) in tables
    assert 'owner_id' in [column[1] for column in asset_columns]
    assert asset_count == 1
    assert evidence_count == 3

    assert admin is not None
    assert admin[1] == "admin"
    assert admin[2] == "admin"
    assert admin[3] != "test-admin-token"
    assert asset_owner[0] == admin[0]
