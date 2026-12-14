
import pytest
from fastapi.testclient import TestClient
from datetime import datetime, timedelta, timezone
from backend.app import main
from backend.app.database import initialize_database


def test_expired_token_is_rejected(client):
    token = create_user_and_login(client, "expiryuser")

    connection = main.get_connection()

    try:
        expired_at = (
            datetime.now(timezone.utc) - timedelta(hours=1)
        ).isoformat()

        connection.execute(
            """
            UPDATE users
            SET token_expires_at = ?
            WHERE username = ?
            """,
            (expired_at, "expiryuser")
        )

        connection.commit()

    finally:
        connection.close()

    response = client.get(
        "/assets",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 401


def test_token_without_expiry_is_rejected(client):
    token = create_user_and_login(client, "missingexpiry")

    connection = main.get_connection()

    try:
        connection.execute(
            """
            UPDATE users
            SET token_expires_at = NULL
            WHERE username = ?
            """,
            ("missingexpiry",)
        )

        connection.commit()

    finally:
        connection.close()

    response = client.get(
        "/assets",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 401

@pytest.fixture
def client(tmp_path, monkeypatch):
    test_database = tmp_path / "test_auth.db"

    monkeypatch.setenv(
        "CONTINUITYPROOF_API_KEY",
        "test-only-api-key"
    )

    initialize_database(
        test_database,
        admin_token="test-only-api-key"
    )

    original_get_connection = main.get_connection

    def override_get_connection():
        return original_get_connection(test_database)

    monkeypatch.setattr(
        main,
        "get_connection",
        override_get_connection
    )

    with TestClient(main.app) as test_client:
        yield test_client


def create_user_and_login(client, username):
    password = "ContinuityProof-Test-2026!"

    registration = client.post(
        "/auth/register",
        json={
            "username": username,
            "password": password
        }
    )

    assert registration.status_code == 201

    login = client.post(
        "/auth/login",
        json={
            "username": username,
            "password": password
        }
    )

    assert login.status_code == 200

    return login.json()["access_token"]


def test_user_can_register_and_login(client):
    token = create_user_and_login(client, "userone")

    assert token
    assert len(token) > 20


def test_login_rejects_incorrect_password(client):
    create_user_and_login(client, "userone")

    response = client.post(
        "/auth/login",
        json={
            "username": "userone",
            "password": "Wrong-Password-2026!"
        }
    )

    assert response.status_code == 401


def test_registered_user_can_access_own_assets(client):
    token = create_user_and_login(client, "userone")

    response = client.post(
        "/assets",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "asset_name": "User One Server",
            "asset_type": "Windows Server",
            "hostname": "USERONE-SRV01",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert response.status_code == 201


def test_two_users_cannot_access_each_others_assets(client):
    token_one = create_user_and_login(client, "userone")
    token_two = create_user_and_login(client, "usertwo")

    headers_one = {
        "Authorization": f"Bearer {token_one}"
    }

    headers_two = {
        "Authorization": f"Bearer {token_two}"
    }

    asset = client.post(
        "/assets",
        headers=headers_one,
        json={
            "asset_name": "Private Server",
            "asset_type": "Windows Server",
            "hostname": "PRIVATE-USERONE01",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert asset.status_code == 201

    asset_id = asset.json()["id"]

    own_asset = client.get(
        f"/assets/{asset_id}",
        headers=headers_one
    )

    assert own_asset.status_code == 200

    other_asset = client.get(
        f"/assets/{asset_id}",
        headers=headers_two
    )

    assert other_asset.status_code == 404

    other_assets = client.get(
        "/assets",
        headers=headers_two
    )

    assert other_assets.status_code == 200
    assert all(
        item["id"] != asset_id
        for item in other_assets.json()
    )


def test_different_users_can_register_same_hostname(client):
    token_one = create_user_and_login(client, "userone")
    token_two = create_user_and_login(client, "usertwo")

    headers_one = {
        "Authorization": f"Bearer {token_one}"
    }

    headers_two = {
        "Authorization": f"Bearer {token_two}"
    }

    asset_one = client.post(
        "/assets",
        headers=headers_one,
        json={
            "asset_name": "Company One Server",
            "asset_type": "Windows Server",
            "hostname": "SHARED-HOSTNAME",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert asset_one.status_code == 201

    asset_two = client.post(
        "/assets",
        headers=headers_two,
        json={
            "asset_name": "Company Two Server",
            "asset_type": "Windows Server",
            "hostname": "SHARED-HOSTNAME",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert asset_two.status_code == 201

def test_user_cannot_collect_evidence_for_another_users_asset(client):
    token_one = create_user_and_login(client, "evidenceowner")
    token_two = create_user_and_login(client, "evidencevisitor")

    headers_one = {
        "Authorization": f"Bearer {token_one}"
    }

    headers_two = {
        "Authorization": f"Bearer {token_two}"
    }

    asset = client.post(
        "/assets",
        headers=headers_one,
        json={
            "asset_name": "Private Evidence Server",
            "asset_type": "Windows Server",
            "hostname": "PRIVATE-EVIDENCE01",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert asset.status_code == 201

    asset_id = asset.json()["id"]

    response = client.post(
        f"/assets/{asset_id}/evidence/collect",
        headers=headers_two
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Asset not found."


def test_user_cannot_access_another_users_recovery_assessment(client):
    token_one = create_user_and_login(client, "recoveryowner")
    token_two = create_user_and_login(client, "recoveryvisitor")

    headers_one = {
        "Authorization": f"Bearer {token_one}"
    }

    headers_two = {
        "Authorization": f"Bearer {token_two}"
    }

    asset = client.post(
        "/assets",
        headers=headers_one,
        json={
            "asset_name": "Private Recovery Server",
            "asset_type": "Windows Server",
            "hostname": "PRIVATE-RECOVERY01",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert asset.status_code == 201

    asset_id = asset.json()["id"]

    response = client.get(
        f"/assets/{asset_id}/recovery-assessment",
        headers=headers_two
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Asset not found."
