
import json
import sqlite3

import pytest

from backend.app.database import (
    get_connection,
    initialize_database,
    save_evidence,
)


@pytest.fixture
def test_database(tmp_path):
    database_path = tmp_path / "evidence-test.db"

    initialize_database(database_path)

    connection = get_connection(database_path)

    try:
        cursor = connection.execute(
            """
            INSERT INTO assets (
                asset_name,
                asset_type,
                hostname,
                operating_system,
                environment
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "Test Domain Controller",
                "Active Directory",
                "TEST-DC01",
                "Windows Server 2022",
                "testing",
            ),
        )

        connection.commit()
        asset_id = cursor.lastrowid

    finally:
        connection.close()

    return database_path, asset_id


def test_save_evidence_successfully(test_database):
    database_path, asset_id = test_database

    evidence_data = {
        "operating_system": "Windows Server 2022",
        "hostname": "TEST-DC01",
        "services": [
            {"name": "DNS", "status": "running"},
        ],
    }

    saved = save_evidence(
        asset_id=asset_id,
        collector="windows_server",
        collection_type="simulated",
        status="success",
        collected_at="2026-11-22T12:00:00+00:00",
        evidence_data=evidence_data,
        database_path=database_path,
    )

    assert saved["asset_id"] == asset_id
    assert saved["collector"] == "windows_server"
    assert saved["collection_type"] == "simulated"
    assert saved["status"] == "success"
    assert json.loads(saved["evidence_data"]) == evidence_data


def test_asset_can_have_multiple_evidence_records(test_database):
    database_path, asset_id = test_database

    for timestamp in [
        "2026-11-22T12:00:00+00:00",
        "2026-11-22T13:00:00+00:00",
    ]:
        save_evidence(
            asset_id=asset_id,
            collector="windows_server",
            collection_type="simulated",
            status="success",
            collected_at=timestamp,
            evidence_data={"hostname": "TEST-DC01"},
            database_path=database_path,
        )

    connection = get_connection(database_path)

    try:
        records = connection.execute(
            "SELECT * FROM evidence WHERE asset_id = ?",
            (asset_id,),
        ).fetchall()

        assert len(records) == 2

    finally:
        connection.close()


def test_evidence_rejects_nonexistent_asset(test_database):
    database_path, _ = test_database

    with pytest.raises(sqlite3.IntegrityError):
        save_evidence(
            asset_id=9999,
            collector="windows_server",
            collection_type="simulated",
            status="success",
            collected_at="2026-11-22T12:00:00+00:00",
            evidence_data={"hostname": "UNKNOWN"},
            database_path=database_path,
        )
