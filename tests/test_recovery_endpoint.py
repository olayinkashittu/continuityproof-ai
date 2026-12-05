import pytest
from fastapi.testclient import TestClient

from backend.app.database import initialize_database, save_evidence
from backend.app.main import app, get_connection


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_database = tmp_path / "test_recovery_endpoint.db"

    initialize_database(
    test_database,
    admin_token="test-only-api-key"
)

    def override_get_connection():
        return get_connection(test_database)

    monkeypatch.setattr(
        "backend.app.main.get_connection",
        override_get_connection
    )

    monkeypatch.setenv(
        "CONTINUITYPROOF_API_KEY",
        "test-only-api-key"
    )

    with TestClient(
        app,
        headers={"Authorization": "Bearer test-only-api-key"}
    ) as test_client:
        test_client.test_database = test_database
        yield test_client


def create_test_asset(client):
    asset_data = {
        "asset_name": "NovaSol Recovery Test Server",
        "asset_type": "Windows Server",
        "hostname": "NS-RECOVERY01",
        "operating_system": "Windows Server 2022",
        "environment": "testing"
    }

    response = client.post("/assets", json=asset_data)

    assert response.status_code == 201

    return response.json()["id"]


def test_recovery_assessment_requires_authentication(client):
    with TestClient(app) as unauthenticated_client:
        response = unauthenticated_client.get(
            "/assets/1/recovery-assessment"
        )

    assert response.status_code == 401
    assert response.json()["detail"] == "Authentication required."


def test_recovery_assessment_returns_404_for_missing_asset(client):
    response = client.get("/assets/999/recovery-assessment")

    assert response.status_code == 404
    assert response.json()["detail"] == "Asset not found."


def test_recovery_assessment_handles_asset_without_evidence(client):
    asset_id = create_test_asset(client)

    response = client.get(
        f"/assets/{asset_id}/recovery-assessment"
    )

    assert response.status_code == 200
    assert response.json()["confidence"] == 0
    assert response.json()["recovery_verified"] is False


def test_recovery_assessment_uses_stored_evidence(client):
    asset_id = create_test_asset(client)

    save_evidence(
        asset_id=asset_id,
        database_path=client.test_database,
        collector="windows_server",
        collection_type="simulated",
        status="success",
        collected_at="2026-11-29T10:00:00+00:00",
        evidence_data={
            "operating_system": "Windows Server 2022",
            "hostname": "NS-RECOVERY01",
            "services": [
                {"name": "DNS", "status": "running"},
                {"name": "DHCP", "status": "running"},
                {"name": "Windows Update", "status": "stopped"}
            ]
        }
    )

    response = client.get(
        f"/assets/{asset_id}/recovery-assessment"
    )

    assert response.status_code == 200

    assessment = response.json()

    assert isinstance(assessment["confidence"], int)
    assert 0 <= assessment["confidence"] <= 100
    assert assessment["recovery_verified"] is False
    assert any(
    service["service"] == "Windows Update"
    and service["status"] == "failure_observed"
    for service in assessment["service_health"]
)