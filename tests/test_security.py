
import pytest
from fastapi.testclient import TestClient

from backend.app.database import initialize_database
from backend.app.main import app, get_connection


@pytest.fixture
def client(tmp_path, monkeypatch):
    test_database = tmp_path / "test_security.db"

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
        yield test_client


def test_assets_requires_authentication(client):
    with TestClient(app) as unauthenticated_client:
        response = unauthenticated_client.get("/assets")

    assert response.status_code == 401
    assert response.json()["detail"] == "Authentication required."


def test_assets_rejects_invalid_api_key(client):
    response = client.get(
        "/assets",
        headers={"Authorization": "Bearer wrong-api-key"}
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid authentication credentials."


def test_sql_injection_is_treated_as_data(client):
    malicious_input = "'; DROP TABLE assets; --"

    asset_data = {
        "asset_name": malicious_input,
        "asset_type": "Windows Server",
        "hostname": "NS-SECURITY01",
        "operating_system": "Windows Server 2022",
        "environment": "development"
    }

    response = client.post("/assets", json=asset_data)

    assert response.status_code == 201
    assert response.json()["asset_name"] == malicious_input

    list_response = client.get("/assets")

    assert list_response.status_code == 200
    assert any(
        asset["asset_name"] == malicious_input
        for asset in list_response.json()
    )


def test_assets_endpoint_returns_list(client):
    response = client.get("/assets")

    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_invalid_environment_is_rejected(client):
    asset_data = {
        "asset_name": "Security Test Server",
        "asset_type": "Windows Server",
        "hostname": "NS-SECURITY02",
        "operating_system": "Windows Server 2022",
        "environment": "malicious-environment"
    }

    response = client.post("/assets", json=asset_data)

    assert response.status_code == 422


def test_nonexistent_asset_returns_not_found(client):
    response = client.get("/assets/999999")

    assert response.status_code == 404
