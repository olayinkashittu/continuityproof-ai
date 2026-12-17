
import os
import secrets
import json
import hashlib
import sqlite3

from datetime import datetime, timedelta, timezone
from backend.app.authentication import hash_password, verify_password
from backend.app.collectors.windows_server import collect_windows_server_evidence
from backend.app.database import save_evidence
from backend.app.recovery.verification import assess_recovery_readiness

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, field_validator

from backend.app.database import DATABASE_PATH, get_connection, initialize_database

load_dotenv()

app = FastAPI(
    title="ContinuityProof AI",
    description="An AI-powered IT infrastructure recovery verification platform.",
    version="0.2.0"
)

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "ContinuityProof AI backend"
    }

security = HTTPBearer(auto_error=False)

def verify_api_key(
    credentials: HTTPAuthorizationCredentials | None = Depends(security)
):
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required."
        )

    token_hash = hashlib.sha256(
        credentials.credentials.encode("utf-8")
    ).hexdigest()

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT id, token_expires_at
            FROM users
            WHERE token_hash = ?
            AND is_active = 1
            """,
            (token_hash,)
        ).fetchone()

        if user is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid authentication credentials."
            )

        expires_at = user["token_expires_at"]

        if not expires_at:
            raise HTTPException(
                status_code=401,
                detail="Authentication token has no expiry."
            )

        try:
            expiry = datetime.fromisoformat(expires_at)

            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)

        except (TypeError, ValueError):
            raise HTTPException(
                status_code=401,
                detail="Authentication token expiry is invalid."
            )

        if expiry <= datetime.now(timezone.utc):
            raise HTTPException(
                status_code=401,
                detail="Authentication token has expired."
            )

        return user["id"]

    finally:
        connection.close()

def get_active_organisation_membership(
    connection,
    user_id: int,
    organisation_id: int | None = None
):
    memberships = connection.execute(
        """
        SELECT organisation_id, role
        FROM organisation_memberships
        WHERE user_id = ?
        AND status = 'active'
        ORDER BY organisation_id
        """,
        (user_id,)
    ).fetchall()

    if not memberships:
        raise HTTPException(
            status_code=403,
            detail="No active organisation membership."
        )

    if organisation_id is None:
        if len(memberships) > 1:
            raise HTTPException(
                status_code=400,
                detail="X-Organisation-ID header is required."
            )

        return memberships[0]

    for membership in memberships:
        if membership["organisation_id"] == organisation_id:
            return membership

    raise HTTPException(
        status_code=403,
        detail="No active membership in the selected organisation."
    )

initialize_database(
    admin_token=os.getenv("CONTINUITYPROOF_API_KEY")
)

class UserRegister(BaseModel):
    username: str = Field(
        min_length=3,
        max_length=32,
        pattern=r"^[A-Za-z0-9_.-]+$"
    )
    password: str = Field(
        min_length=12,
        max_length=128
    )

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value):
        value = value.strip().lower()

        if len(value) < 3 or len(value) > 32:
            raise ValueError("Username must be 3â€“32 characters.")

        return value

class UserLogin(BaseModel):
    username: str
    password: str

@app.post("/auth/login")
def login_user(user: UserLogin):
    connection = get_connection()

    try:
        username = user.username.strip().lower()

        account = connection.execute(
            """
            SELECT id, username, role, password_hash
            FROM users
            WHERE username = ?
            AND is_active = 1
            """,
            (username,)
        ).fetchone()

        if (
            account is None
            or not account["password_hash"]
            or not verify_password(
                user.password,
                account["password_hash"]
            )
        ):
            raise HTTPException(
                status_code=401,
                detail="Invalid username or password."
            )

        access_token = secrets.token_urlsafe(32)

        token_hash = hashlib.sha256(
            access_token.encode("utf-8")
        ).hexdigest()

        expires_at = (
            datetime.now(timezone.utc) + timedelta(hours=12)
        ).isoformat()

        connection.execute(
            """
            UPDATE users
            SET token_hash = ?,
                token_expires_at = ?
            WHERE id = ?
            """,
            (token_hash, expires_at, account["id"])
        )

        connection.commit()

        return {
            "access_token": access_token,
            "token_type": "bearer",
            "expires_at": expires_at,
            "user_id": account["id"],
            "username": account["username"],
            "role": account["role"]
        }

    finally:
        connection.close()

@app.post("/auth/logout")
def logout_user(
    user_id: int = Depends(verify_api_key)
):
    connection = get_connection()

    try:
        connection.execute(
            """
            UPDATE users
            SET token_hash = ?,
                token_expires_at = ?
            WHERE id = ?
            """,
            (
                hashlib.sha256(
                    secrets.token_bytes(32)
                ).hexdigest(),
                datetime.now(timezone.utc).isoformat(),
                user_id
            )
        )

        connection.commit()

        return {
            "message": "Logged out successfully."
        }

    finally:
        connection.close()

@app.get("/organisations")
def list_user_organisations(
    user_id: int = Depends(verify_api_key)
):
    connection = get_connection()

    try:
        organisations = connection.execute(
            """
            SELECT
                o.id AS organisation_id,
                o.name AS organisation_name,
                om.role
            FROM organisations o
            JOIN organisation_memberships om
                ON om.organisation_id = o.id
            WHERE om.user_id = ?
            AND om.status = 'active'
            ORDER BY o.name
            """,
            (user_id,)
        ).fetchall()

        return [
            dict(organisation)
            for organisation in organisations
        ]

    finally:
        connection.close()


@app.post("/auth/register", status_code=201)

def register_user(user: UserRegister):
    connection = get_connection()

    try:
        password_hash = hash_password(user.password)

        # Retain a unique random value for the legacy token_hash field.
        random_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(
            random_token.encode("utf-8")
        ).hexdigest()

        cursor = connection.execute(
            """
            INSERT INTO users (
                username,
                role,
                token_hash,
                password_hash
            )
            VALUES (?, 'user', ?, ?)
            """,
            (
                user.username,
                token_hash,
                password_hash
            )
        )

        new_user_id = cursor.lastrowid

        organisation_cursor = connection.execute(
            """
            INSERT INTO organisations (
                name,
                created_by
            )
            VALUES (?, ?)
            """,
            (
                f"{user.username} Organisation",
                new_user_id
            )
        )

        organisation_id = organisation_cursor.lastrowid

        connection.execute(
            """
            INSERT INTO organisation_memberships (
                organisation_id,
                user_id,
                role,
                status
            )
            VALUES (?, ?, 'org_admin', 'active')
            """,
            (organisation_id, new_user_id)
        )

        connection.commit()

        return {
            "message": "Account created successfully.",
            "user_id": new_user_id,
            "organisation_id": organisation_id,
            "username": user.username,
            "role": "user"
        }

    except sqlite3.IntegrityError:
        connection.rollback()

        raise HTTPException(
            status_code=409,
            detail="Username is already registered."
        )

    finally:
        connection.close()

class AssetCreate(BaseModel):
    asset_name: str = Field(min_length=1, max_length=100)
    asset_type: str = Field(min_length=1, max_length=50)
    hostname: str | None = None
    operating_system: str | None = None
    environment: str = Field(default="unknown", min_length=1)

    @field_validator("asset_name", "asset_type", "environment")
    @classmethod
    def reject_blank_values(cls, value):
        if not value.strip():
            raise ValueError("This field cannot contain only spaces.")
        return value.strip()

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, value):
        allowed_environments = {
            "production",
            "development",
            "testing",
            "staging",
            "unknown"
        }

        if value.lower() not in allowed_environments:
            raise ValueError("Invalid environment value.")

        return value.lower()


@app.get("/")
def home():
    return {
        "product": "ContinuityProof AI",
        "message": "Welcome to ContinuityProof AI",
        "status": "running"
    }

@app.post("/assets", status_code=201)
def register_asset(
    asset: AssetCreate,
    user_id: int = Depends(verify_api_key),
    organisation_id: int | None = Header(default=None, alias="X-Organisation-ID")
):

    connection = get_connection()

    try:
        membership = get_active_organisation_membership(
            connection,
            user_id,
            organisation_id
        )

        organisation_id = membership["organisation_id"]
        if asset.hostname and asset.hostname.strip():
            existing_asset = connection.execute(
                """
                SELECT id FROM assets
                WHERE LOWER(TRIM(hostname)) = LOWER(TRIM(?))
                AND organisation_id = ?
                """,
                (asset.hostname, organisation_id)
            ).fetchone()

            if existing_asset:
                raise HTTPException(
                    status_code=409,
                    detail=f"An asset with hostname '{asset.hostname}' already exists."
                )

        cursor = connection.execute(
            """
            INSERT INTO assets (
                asset_name,
                asset_type,
                hostname,
                operating_system,
                environment,
                owner_id,
                organisation_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                asset.asset_name,
                asset.asset_type,
                asset.hostname,
                asset.operating_system,
                asset.environment,
                user_id,
                organisation_id
            )
        )

        connection.commit()

        new_asset = connection.execute(
            "SELECT * FROM assets WHERE id = ?",
            (cursor.lastrowid,)
        ).fetchone()

        return dict(new_asset)

    finally:
        connection.close()

@app.get("/assets/{asset_id}")
def get_asset(
    asset_id: int,
    user_id: int = Depends(verify_api_key),
    organisation_id: int | None = Header(default=None, alias="X-Organisation-ID")
):
    connection = get_connection()

    try:
        membership = get_active_organisation_membership(
            connection,
            user_id,
            organisation_id
        )

        organisation_id = membership["organisation_id"]

        asset = connection.execute(
            """
            SELECT * FROM assets
            WHERE id = ? AND organisation_id = ?
            """,
            (asset_id, organisation_id)
        ).fetchone()

        if asset is None:
            raise HTTPException(
                status_code=404,
                detail="Asset not found."
            )

        return dict(asset)

    finally:
        connection.close()

@app.put("/assets/{asset_id}")
def update_asset(
    asset_id: int,
    asset: AssetCreate,
    user_id: int = Depends(verify_api_key),
    organisation_id: int | None = Header(default=None, alias="X-Organisation-ID")
):
    connection = get_connection()

    try:
        membership = get_active_organisation_membership(
            connection,
            user_id,
            organisation_id
        )

        if membership["role"] != "org_admin":
            raise HTTPException(
                status_code=403,
                detail="Only organisation administrators can update assets."
            )

        organisation_id = membership["organisation_id"]

        existing_asset = connection.execute(
            """
            SELECT * FROM assets
            WHERE id = ? AND organisation_id = ?
            """,
            (asset_id, organisation_id)
        ).fetchone()

        if existing_asset is None:
            raise HTTPException(
                status_code=404,
                detail="Asset not found."
            )

        if asset.hostname and asset.hostname.strip():
            duplicate = connection.execute(
                """
                SELECT id FROM assets
                WHERE LOWER(TRIM(hostname)) = LOWER(TRIM(?))
                AND id != ?
                AND organisation_id = ?
                """,
                (asset.hostname, asset_id, organisation_id)
            ).fetchone()

            if duplicate:
                raise HTTPException(
                    status_code=409,
                    detail="Another asset already uses this hostname."
                )

        connection.execute(
            """
            UPDATE assets
            SET asset_name = ?,
                asset_type = ?,
                hostname = ?,
                operating_system = ?,
                environment = ?
            WHERE id = ? AND organisation_id = ?
            """,
            (
                asset.asset_name,
                asset.asset_type,
                asset.hostname,
                asset.operating_system,
                asset.environment,
                asset_id,
                organisation_id
            )
        )

        connection.commit()

        updated_asset = connection.execute(
            "SELECT * FROM assets WHERE id = ? AND organisation_id = ?",
            (asset_id, organisation_id)
        ).fetchone()

        return dict(updated_asset)

    finally:
        connection.close()

@app.get("/assets")
def list_assets(
    user_id: int = Depends(verify_api_key),
    organisation_id: int | None = Header(default=None, alias="X-Organisation-ID")
):
    connection = get_connection()

    try:
        membership = get_active_organisation_membership(
            connection,
            user_id,
            organisation_id
        )

        organisation_id = membership["organisation_id"]

        assets = connection.execute(
            """
            SELECT * FROM assets
            WHERE organisation_id = ?
            ORDER BY id
            """,
            (organisation_id,)
        ).fetchall()

        return [dict(asset) for asset in assets]

    finally:
        connection.close()

@app.delete("/assets/{asset_id}")
def delete_asset(
    asset_id: int,
    user_id: int = Depends(verify_api_key),
    organisation_id: int | None = Header(default=None, alias="X-Organisation-ID")
):
    connection = get_connection()

    try:
        membership = get_active_organisation_membership(
            connection,
            user_id,
            organisation_id
        )

        if membership["role"] != "org_admin":
            raise HTTPException(
                status_code=403,
                detail="Only organisation administrators can delete assets."
            )

        organisation_id = membership["organisation_id"]

        existing_asset = connection.execute(
            """
            SELECT id FROM assets
            WHERE id = ? AND organisation_id = ?
            """,
            (asset_id, organisation_id)
        ).fetchone()

        if existing_asset is None:
            raise HTTPException(
                status_code=404,
                detail="Asset not found."
            )

        connection.execute(
            """
            DELETE FROM assets
            WHERE id = ? AND organisation_id = ?
            """,
            (asset_id, organisation_id)
        )

        connection.commit()

        return {
            "message": "Asset deleted successfully.",
            "asset_id": asset_id
        }

    finally:
        connection.close()

@app.post("/assets/{asset_id}/evidence/collect", status_code=201)
def collect_asset_evidence(
    asset_id: int,
    user_id: int = Depends(verify_api_key),
    organisation_id: int | None = Header(default=None, alias="X-Organisation-ID")
):
    connection = get_connection()

    try:
        membership = get_active_organisation_membership(
            connection,
            user_id,
            organisation_id
        )

        organisation_id = membership["organisation_id"]

        asset = connection.execute(
            """
            SELECT * FROM assets
            WHERE id = ? AND organisation_id = ?
            """,
            (asset_id, organisation_id)
        ).fetchone()

        if asset is None:
            raise HTTPException(
                status_code=404,
                detail="Asset not found."
            )

        asset = dict(asset)

    finally:
        connection.close()

    collected = collect_windows_server_evidence()

    collected["evidence"]["hostname"] = asset["hostname"]
    collected["evidence"]["operating_system"] = (
        asset["operating_system"]
        or collected["evidence"]["operating_system"]
    )
    collected["evidence"]["environment"] = asset["environment"]

    saved = save_evidence(
        asset_id=asset_id,
        collector=collected["collector"],
        collection_type=collected["collection_type"],
        status=collected["status"],
        collected_at=collected["collected_at"],
        evidence_data=collected["evidence"]
    )

    saved["evidence_data"] = json.loads(saved["evidence_data"])

    return saved

@app.get("/assets/{asset_id}/recovery-assessment")
def get_asset_recovery_assessment(
    asset_id: int,
    user_id: int = Depends(verify_api_key),
    organisation_id: int | None = Header(default=None, alias="X-Organisation-ID")
):
    connection = get_connection()

    try:
        membership = get_active_organisation_membership(
            connection,
            user_id,
            organisation_id
        )

        organisation_id = membership["organisation_id"]

        asset_row = connection.execute(
            """
            SELECT * FROM assets
            WHERE id = ? AND organisation_id = ?
            """,
            (asset_id, organisation_id)
        ).fetchone()

        if asset_row is None:
            raise HTTPException(
                status_code=404,
                detail="Asset not found."
            )

        evidence_rows = connection.execute(
            """
            SELECT * FROM evidence
            WHERE asset_id = ?
            ORDER BY collected_at ASC, id ASC
            """,
            (asset_id,)
        ).fetchall()

        asset = dict(asset_row)
        evidence_records = [dict(row) for row in evidence_rows]

    finally:
        connection.close()

    return assess_recovery_readiness(asset, evidence_records)

from fastapi.staticfiles import StaticFiles
from pathlib import Path

app.mount(
    "/dashboard",
    StaticFiles(
        directory=Path(__file__).resolve().parents[2] / "frontend",
        html=True
    ),
    name="frontend"
)
