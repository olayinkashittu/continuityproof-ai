
import os
import secrets
import json 
import hashlib

from backend.app.collectors.windows_server import collect_windows_server_evidence
from backend.app.database import save_evidence
from backend.app.recovery.verification import assess_recovery_readiness

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends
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
    expected_api_key = os.getenv("CONTINUITYPROOF_API_KEY")

    if not expected_api_key:
        raise HTTPException(
            status_code=503,
            detail="Authentication is not configured."
        )

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required."
        )

    if not secrets.compare_digest(
        credentials.credentials,
        expected_api_key
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid authentication credentials."
        )

    token_hash = hashlib.sha256(
        credentials.credentials.encode("utf-8")
    ).hexdigest()

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT id FROM users
            WHERE token_hash = ?
            AND is_active = 1
            """,
            (token_hash,)
        ).fetchone()

        if user is None:
            raise HTTPException(
                status_code=401,
                detail="Authenticated user not found or inactive."
            )

        return user["id"]

    finally:
        connection.close()

initialize_database(
    admin_token=os.getenv("CONTINUITYPROOF_API_KEY")
)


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
    user_id: int = Depends(verify_api_key)
):
    connection = get_connection()

    try:
        if asset.hostname and asset.hostname.strip():
            existing_asset = connection.execute(
                """
                SELECT id FROM assets
                WHERE LOWER(TRIM(hostname)) = LOWER(TRIM(?))
                """,
                (asset.hostname,)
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
                owner_id
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                asset.asset_name,
                asset.asset_type,
                asset.hostname,
                asset.operating_system,
                asset.environment,
                user_id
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
    user_id: int = Depends(verify_api_key)
):
    connection = get_connection()

    try:
        asset = connection.execute(
            """
            SELECT * FROM assets
            WHERE id = ? AND owner_id = ?
            """,
            (asset_id, user_id)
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
    user_id: int = Depends(verify_api_key)
):
    connection = get_connection()

    try:
        existing_asset = connection.execute(
            """
            SELECT * FROM assets
            WHERE id = ? AND owner_id = ?
            """,
            (asset_id, user_id)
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
                """,
                (asset.hostname, asset_id)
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
            WHERE id = ? AND owner_id = ?
            """,
            (
                asset.asset_name,
                asset.asset_type,
                asset.hostname,
                asset.operating_system,
                asset.environment,
                asset_id,
                user_id
            )
        )

        connection.commit()

        updated_asset = connection.execute(
            "SELECT * FROM assets WHERE id = ? AND owner_id = ?",
            (asset_id, user_id)
        ).fetchone()

        return dict(updated_asset)

    finally:
        connection.close()

@app.get("/assets")
def list_assets(
    user_id: int = Depends(verify_api_key)
):
    connection = get_connection()

    try:
        assets = connection.execute(
            """
            SELECT * FROM assets
            WHERE owner_id = ?
            ORDER BY id
            """,
            (user_id,)
        ).fetchall()

        return [dict(asset) for asset in assets]

    finally:
        connection.close()

@app.delete("/assets/{asset_id}")
def delete_asset(
    asset_id: int,
    user_id: int = Depends(verify_api_key)
):
    connection = get_connection()

    try:
        existing_asset = connection.execute(
            """
            SELECT id FROM assets
            WHERE id = ? AND owner_id = ?
            """,
            (asset_id, user_id)
        ).fetchone()

        if existing_asset is None:
            raise HTTPException(
                status_code=404,
                detail="Asset not found."
            )

        connection.execute(
            """
            DELETE FROM assets
            WHERE id = ? AND owner_id = ?
            """,
            (asset_id, user_id)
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
    user_id: int = Depends(verify_api_key)
):
    connection = get_connection()

    try:
        asset = connection.execute(
            """
            SELECT * FROM assets
            WHERE id = ? AND owner_id = ?
            """,
            (asset_id, user_id)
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
    user_id: int = Depends(verify_api_key)
):
    connection = get_connection()

    try:
        asset_row = connection.execute(
            """
            SELECT * FROM assets
            WHERE id = ? AND owner_id = ?
            """,
            (asset_id, user_id)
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