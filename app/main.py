import json
import logging
import os
import re
import time
from typing import Optional

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, HTTPException, UploadFile

load_dotenv()  # reads .env if present; real environment variables take precedence

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("sbom-api")

MAX_SIZE_BYTES = 5 * 1024 * 1024  # SBOMs are small; reject anything bigger
SAFE_PART = re.compile(r"^[A-Za-z0-9._-]{1,128}$")  # allowed in S3 key parts

app = FastAPI(title="SBOM Upload API", version="0.1.0")


def get_bucket() -> str:
    bucket = os.environ.get("S3_BUCKET")
    if not bucket:
        log.error("S3_BUCKET is not configured")
        raise HTTPException(status_code=500, detail="S3_BUCKET is not configured")
    return bucket


def describe_error(exc: Exception) -> str:
    """One-line description of a boto error for the logs. Never contains credentials."""
    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        meta = exc.response.get("ResponseMetadata", {})
        return (
            f"ClientError code={err.get('Code')} message={err.get('Message')!r} "
            f"operation={exc.operation_name} http={meta.get('HTTPStatusCode')} "
            f"request_id={meta.get('RequestId')}"
        )
    return f"{type(exc).__name__}: {exc}"


def get_s3():
    region = os.environ.get("AWS_REGION")
    try:
        session = boto3.Session(region_name=region)
        client = session.client("s3")
    except BotoCoreError as exc:
        log.error("Cannot create S3 client: region=%s profile=%s %s",
                  region, os.environ.get("AWS_PROFILE"), describe_error(exc), exc_info=True)
        raise
    # Log only where the credentials come from (env, profile, role ...), never the keys.
    credentials = session.get_credentials()
    log.info(
        "S3 client ready: region=%s profile=%s credentials=%s",
        client.meta.region_name,
        os.environ.get("AWS_PROFILE"),
        credentials.method if credentials else "NONE FOUND",
    )
    return client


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


KEY_PATTERN = re.compile(r"^sboms/([^/]+)/([^/]+)\.cdx\.json$")


@app.get(
    "/sboms",
    summary="List all SBOMs including their content",
    description="Reads every sboms/<name>/<version>.cdx.json from S3 and returns them in one response.",
    responses={
        500: {"description": "S3_BUCKET is not configured"},
        502: {"description": "Reading from S3 failed"},
    },
)
def get_all_sboms(bucket: str = Depends(get_bucket), s3=Depends(get_s3)):
    started = time.monotonic()
    log.info("GET /sboms: listing s3://%s/sboms/", bucket)
    sboms = []
    seen = skipped = 0
    key = None
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket, Prefix="sboms/"):
            log.debug("Listed page with %d objects", len(page.get("Contents", [])))
            for obj in page.get("Contents", []):
                key = obj["Key"]
                match = KEY_PATTERN.match(key)
                if not match:
                    log.debug("Ignoring non-SBOM key: %s", key)
                    skipped += 1
                    continue  # ignore folder placeholders and foreign files
                seen += 1
                body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
                try:
                    content = json.loads(body)
                except json.JSONDecodeError as exc:
                    log.warning("Skipping broken JSON: key=%s error=%s", key, exc)
                    skipped += 1
                    continue  # skip broken files instead of failing the whole request
                sboms.append(
                    {
                        "name": match.group(1),
                        "version": match.group(2),
                        "key": key,
                        "last_modified": obj["LastModified"].isoformat(),
                        "sbom": content,
                    }
                )
    except (ClientError, BotoCoreError) as exc:
        log.error(
            "Reading from S3 failed: bucket=%s last_key=%s after=%.2fs %s",
            bucket, key, time.monotonic() - started, describe_error(exc), exc_info=True,
        )
        raise HTTPException(status_code=502, detail="Reading from S3 failed")
    log.info(
        "GET /sboms ok: returned=%d checked=%d skipped=%d in %.2fs",
        len(sboms), seen, skipped, time.monotonic() - started,
    )
    return {"count": len(sboms), "sboms": sboms}
