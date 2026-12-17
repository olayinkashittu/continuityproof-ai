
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


def test_users_in_same_organisation_can_access_shared_assets(client):
    token_one = create_user_and_login(client, "orguserone")
    token_two = create_user_and_login(client, "orgusertwo")

    headers_one = {
        "Authorization": f"Bearer {token_one}"
    }

    headers_two = {
        "Authorization": f"Bearer {token_two}"
    }

    connection = main.get_connection()

    try:
        user_one = connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("orguserone",)
        ).fetchone()

        user_two = connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("orgusertwo",)
        ).fetchone()

        organisation = connection.execute(
            """
            SELECT organisation_id
            FROM organisation_memberships
            WHERE user_id = ?
            AND status = 'active'
            """,
            (user_one["id"],)
        ).fetchone()

        connection.execute(
            """
            UPDATE organisation_memberships
            SET organisation_id = ?
            WHERE user_id = ?
            """,
            (organisation["organisation_id"], user_two["id"])
        )

        connection.commit()

    finally:
        connection.close()

    asset = client.post(
        "/assets",
        headers=headers_one,
        json={
            "asset_name": "Shared Organisation Server",
            "asset_type": "Windows Server",
            "hostname": "SHARED-ORG-SRV01",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert asset.status_code == 201

    asset_id = asset.json()["id"]

    shared_asset = client.get(
        f"/assets/{asset_id}",
        headers=headers_two
    )

    assert shared_asset.status_code == 200
    assert shared_asset.json()["id"] == asset_id

    organisation_assets = client.get(
        "/assets",
        headers=headers_two
    )

    assert organisation_assets.status_code == 200
    assert any(
        item["id"] == asset_id
        for item in organisation_assets.json()
    )

def test_suspended_organisation_member_cannot_access_assets(client):
    token = create_user_and_login(client, "suspendedorguser")

    headers = {
        "Authorization": f"Bearer {token}"
    }

    connection = main.get_connection()

    try:
        user = connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("suspendedorguser",)
        ).fetchone()

        connection.execute(
            """
            UPDATE organisation_memberships
            SET status = 'suspended'
            WHERE user_id = ?
            """,
            (user["id"],)
        )

        connection.commit()

    finally:
        connection.close()
    response = client.get(
        "/assets",
        headers=headers
    )

    assert response.status_code == 403

def test_organisation_member_cannot_update_assets(client):
    admin_token = create_user_and_login(client, "rbacupdateadmin")
    member_token = create_user_and_login(client, "rbacupdatemember")

    admin_headers = {
        "Authorization": f"Bearer {admin_token}"
    }
    member_headers = {
        "Authorization": f"Bearer {member_token}"
    }

    connection = main.get_connection()

    try:
        admin = connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("rbacupdateadmin",)
        ).fetchone()

        member = connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("rbacupdatemember",)
        ).fetchone()

        organisation = connection.execute(
            """
            SELECT organisation_id
            FROM organisation_memberships
            WHERE user_id = ? AND status = 'active'
            """,
            (admin["id"],)
        ).fetchone()

        connection.execute(
            """
            UPDATE organisation_memberships
            SET organisation_id = ?, role = 'member'
            WHERE user_id = ?
            """,
            (organisation["organisation_id"], member["id"])
        )

        connection.commit()
    finally:
        connection.close()

    asset = client.post(
        "/assets",
        headers=admin_headers,
        json={
            "asset_name": "RBAC Protected Server",
            "asset_type": "Windows Server",
            "hostname": "RBAC-UPDATE01",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert asset.status_code == 201
    asset_id = asset.json()["id"]

    response = client.put(
        f"/assets/{asset_id}",
        headers=member_headers,
        json={
            "asset_name": "Unauthorised Modification",
            "asset_type": "Windows Server",
            "hostname": "RBAC-UPDATE01",
            "operating_system": "Windows Server 2022",
            "environment": "production"
        }
    )

    assert response.status_code == 403
    assert response.json()["detail"] == (
        "Only organisation administrators can update assets."
    )

def test_organisation_member_cannot_delete_assets(client):
    admin_token = create_user_and_login(client, "rbacdeleteadmin")
    member_token = create_user_and_login(client, "rbacdeletemember")

    admin_headers = {
        "Authorization": f"Bearer {admin_token}"
    }
    member_headers = {
        "Authorization": f"Bearer {member_token}"
    }

    connection = main.get_connection()

    try:
        admin = connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("rbacdeleteadmin",)
        ).fetchone()

        member = connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("rbacdeletemember",)
        ).fetchone()

        organisation = connection.execute(
            """
            SELECT organisation_id
            FROM organisation_memberships
            WHERE user_id = ? AND status = 'active'
            """,
            (admin["id"],)
        ).fetchone()

        connection.execute(
            """
            UPDATE organisation_memberships
            SET organisation_id = ?, role = 'member'
            WHERE user_id = ?
            """,
            (organisation["organisation_id"], member["id"])
        )

        connection.commit()
    finally:
        connection.close()

    asset = client.post(
        "/assets",
        headers=admin_headers,
        json={
            "asset_name": "RBAC Protected Delete Server",
            "asset_type": "Windows Server",
            "hostname": "RBAC-DELETE01",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert asset.status_code == 201
    asset_id = asset.json()["id"]

    response = client.delete(
        f"/assets/{asset_id}",
        headers=member_headers
    )

    assert response.status_code == 403
    assert response.json()["detail"] == (
        "Only organisation administrators can delete assets."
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


def test_user_cannot_update_another_users_asset(client):
    owner_token = create_user_and_login(client, "updateowner")
    visitor_token = create_user_and_login(client, "updatevisitor")

    owner_headers = {
        "Authorization": f"Bearer {owner_token}"
    }

    visitor_headers = {
        "Authorization": f"Bearer {visitor_token}"
    }

    asset = client.post(
        "/assets",
        headers=owner_headers,
        json={
            "asset_name": "Protected Server",
            "asset_type": "Windows Server",
            "hostname": "PROTECTED-SRV01",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert asset.status_code == 201
    asset_id = asset.json()["id"]

    response = client.put(
        f"/assets/{asset_id}",
        headers=visitor_headers,
        json={
            "asset_name": "Modified Server",
            "asset_type": "Windows Server",
            "hostname": "PROTECTED-SRV01",
            "operating_system": "Windows Server 2022",
            "environment": "production"
        }
    )

    assert response.status_code == 404

    owner_check = client.get(
        f"/assets/{asset_id}",
        headers=owner_headers
    )

    assert owner_check.status_code == 200
    assert owner_check.json()["asset_name"] == "Protected Server"


def test_user_cannot_delete_another_users_asset(client):
    owner_token = create_user_and_login(client, "deleteowner")
    visitor_token = create_user_and_login(client, "deletevisitor")

    owner_headers = {
        "Authorization": f"Bearer {owner_token}"
    }

    visitor_headers = {
        "Authorization": f"Bearer {visitor_token}"
    }

    asset = client.post(
        "/assets",
        headers=owner_headers,
        json={
            "asset_name": "Protected Delete Server",
            "asset_type": "Windows Server",
            "hostname": "PROTECTED-DELETE01",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert asset.status_code == 201
    asset_id = asset.json()["id"]

    response = client.delete(
        f"/assets/{asset_id}",
        headers=visitor_headers
    )

    assert response.status_code == 404

    owner_check = client.get(
        f"/assets/{asset_id}",
        headers=owner_headers
    )

    assert owner_check.status_code == 200


def test_user_with_multiple_organisations_must_select_one(client):
    token = create_user_and_login(client, "multi_org_user")

    headers = {
        "Authorization": f"Bearer {token}"
    }

    connection = main.get_connection()

    try:
        user = connection.execute(
            "SELECT id FROM users WHERE username = ?",
            ("multi_org_user",)
        ).fetchone()

        original_membership = connection.execute(
            """
            SELECT organisation_id
            FROM organisation_memberships
            WHERE user_id = ?
            AND status = 'active'
            """,
            (user["id"],)
        ).fetchone()

        original_org_id = original_membership["organisation_id"]

        cursor = connection.execute(
            """
            INSERT INTO organisations (name, created_by)
            VALUES (?, ?)
            """,
            ("Second Test Organisation", user["id"])
        )

        second_org_id = cursor.lastrowid

        connection.execute(
            """
            INSERT INTO organisation_memberships (
                organisation_id, user_id, role, status
            )
            VALUES (?, ?, 'org_admin', 'active')
            """,
            (second_org_id, user["id"])
        )

        connection.commit()

    finally:
        connection.close()

    missing_selection = client.get(
        "/assets",
        headers=headers
    )

    assert missing_selection.status_code == 400

    second_org_headers = {
        **headers,
        "X-Organisation-ID": str(second_org_id)
    }

    create_response = client.post(
        "/assets",
        headers=second_org_headers,
        json={
            "asset_name": "Second Organisation Server",
            "asset_type": "Windows Server",
            "hostname": "SECOND-ORG-SRV01",
            "operating_system": "Windows Server 2022",
            "environment": "testing"
        }
    )

    assert create_response.status_code == 201

    second_org_assets = client.get(
        "/assets",
        headers=second_org_headers
    )

    assert second_org_assets.status_code == 200
    assert len(second_org_assets.json()) == 1

    original_org_headers = {
        **headers,
        "X-Organisation-ID": str(original_org_id)
    }

    original_org_assets = client.get(
        "/assets",
        headers=original_org_headers
    )

    assert original_org_assets.status_code == 200
    assert original_org_assets.json() == []

    invalid_selection = client.get(
        "/assets",
        headers={
            **headers,
            "X-Organisation-ID": "999999"
        }
    )

    assert invalid_selection.status_code == 403

def test_user_can_only_list_their_active_organisations(client):
    token = create_user_and_login(client, "organisation_list_user")

    response = client.get(
        "/organisations",
        headers={
            "Authorization": f"Bearer {token}"
        }
    )

    assert response.status_code == 200

    organisations = response.json()

    assert len(organisations) == 1
    assert organisations[0]["organisation_id"] > 0
    assert organisations[0]["organisation_name"] == (
        "organisation_list_user Organisation"
    )
    assert organisations[0]["role"] == "org_admin"