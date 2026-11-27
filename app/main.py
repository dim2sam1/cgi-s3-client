import json
import os
import re
from typing import Optional

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, HTTPException, UploadFile

load_dotenv()  # reads .env if present; real environment variables take precedence

MAX_SIZE_BYTES = 5 * 1024 * 1024  # SBOMs are small; reject anything bigger
SAFE_PART = re.compile(r"^[A-Za-z0-9._-]{1,128}$")  # allowed in S3 key parts

app = FastAPI(title="SBOM Upload API", version="0.1.0")


def get_bucket() -> str:
    bucket = os.environ.get("S3_BUCKET")
    if not bucket:
        raise HTTPException(status_code=500, detail="S3_BUCKET is not configured")
    return bucket


def get_s3():
    return boto3.client("s3", region_name=os.environ.get("AWS_REGION"))


def parse_sbom(raw: bytes) -> dict:
    """Return the parsed CycloneDX SBOM or raise HTTPException(400)."""
    try:
        sbom = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(status_code=400, detail="File is not valid JSON")
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
        raise HTTPException(status_code=400, detail="Not a CycloneDX SBOM (bomFormat)")
    component = (sbom.get("metadata") or {}).get("component") or {}
    for field in ("name", "version"):
        value = component.get(field)
        if not isinstance(value, str) or not SAFE_PART.match(value) or value in (".", ".."):
            raise HTTPException(
                status_code=400,
                detail=f"metadata.component.{field} is missing or contains invalid characters",
            )
    return sbom


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post(
    "/sboms",
    status_code=201,
    summary="Upload a CycloneDX SBOM",
    description="Validates the SBOM and stores it in S3 as sboms/<name>/<version>.cdx.json.",
    responses={
        400: {"description": "Not valid JSON, not CycloneDX, or name/version missing or invalid"},
        413: {"description": "File larger than 5 MB"},
        500: {"description": "S3_BUCKET is not configured"},
        502: {"description": "Upload to S3 failed"},
    },
)
async def upload_sbom(
    file: UploadFile = File(...),
    bucket: str = Depends(get_bucket),
    s3=Depends(get_s3),
):
    raw = await file.read(MAX_SIZE_BYTES + 1)
    if len(raw) > MAX_SIZE_BYTES:
        raise HTTPException(status_code=413, detail="File too large (max 5 MB)")

    sbom = parse_sbom(raw)
    component = sbom["metadata"]["component"]
    key = f"sboms/{component['name']}/{component['version']}.cdx.json"

    try:
        result = s3.put_object(
            Bucket=bucket,
            Key=key,
            Body=raw,
            ContentType="application/json",
            ServerSideEncryption="AES256",
        )
    except (ClientError, BotoCoreError):
        raise HTTPException(status_code=502, detail="Upload to S3 failed")

    version_id: Optional[str] = result.get("VersionId")
    return {
        "bucket": bucket,
        "key": key,
        "name": component["name"],
        "version": component["version"],
        "s3_version_id": version_id,
    }
