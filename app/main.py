import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from typing import Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.openapi.docs import get_swagger_ui_html

load_dotenv()  # reads .env if present; real environment variables take precedence

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("sbom-api")

MAX_SIZE_BYTES = 5 * 1024 * 1024  # SBOMs are small; reject anything bigger
# Number of parallel S3 downloads for GET /sboms (also the size of the HTTP connection pool)
MAX_WORKERS = max(1, int(os.environ.get("S3_MAX_WORKERS", "16")))
SAFE_PART = re.compile(r"^[A-Za-z0-9._-]{1,128}$")  # allowed in S3 key parts

app = FastAPI(title="SBOM Upload API", version="0.1.0", docs_url=None,
              servers=[{"url": "."}])  # relative: "Try it out" works behind a path-prefix proxy


@app.get("/docs", include_in_schema=False)
def swagger_docs():
    # Relative URL so the docs also work behind a path-prefix proxy (e.g. /proxy/8000/docs)
    return get_swagger_ui_html(openapi_url="openapi.json", title=f"{app.title} - Swagger UI")


def get_bucket() -> str:
    bucket = os.environ.get("S3_BUCKET")
    if not bucket:
        log.error("S3_BUCKET is not configured")
        raise HTTPException(status_code=500, detail="S3_BUCKET is not configured")
    return bucket


def get_report_bucket() -> str:
    bucket = os.environ.get("S3_REPORT_BUCKET")
    if not bucket:
        log.error("S3_REPORT_BUCKET is not configured")
        raise HTTPException(status_code=500, detail="S3_REPORT_BUCKET is not configured")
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


@lru_cache(maxsize=4)
def _create_s3(region, profile):
    """Create the S3 client once per (region, profile) and reuse it for all requests.

    boto3 clients are thread-safe. Reusing one keeps the HTTPS connections to S3 open and
    avoids resolving credentials on every request. A failed creation is not cached.
    """
    try:
        session = boto3.Session(region_name=region)
        client = session.client("s3", config=Config(max_pool_connections=MAX_WORKERS))
    except BotoCoreError as exc:
        log.error("Cannot create S3 client: region=%s profile=%s %s",
                  region, profile, describe_error(exc), exc_info=True)
        raise
    # Log only where the credentials come from (env, profile, role ...), never the keys.
    credentials = session.get_credentials()
    log.info(
        "S3 client created: region=%s profile=%s credentials=%s pool=%d",
        client.meta.region_name,
        profile,
        credentials.method if credentials else "NONE FOUND",
        MAX_WORKERS,
    )
    return client


def get_s3():
    return _create_s3(os.environ.get("AWS_REGION"), os.environ.get("AWS_PROFILE"))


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
    skipped = 0
    wanted = []  # (object summary, regex match) in listing order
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
                wanted.append((obj, match))
        listed_at = time.monotonic()

        def download(item):
            obj_key = item[0]["Key"]
            try:
                return s3.get_object(Bucket=bucket, Key=obj_key)["Body"].read()
            except (ClientError, BotoCoreError) as exc:
                log.error("Download failed: key=%s %s", obj_key, describe_error(exc))
                raise

        # Download in parallel; map() keeps the listing order and re-raises the first error.
        workers = min(MAX_WORKERS, len(wanted)) or 1
        with ThreadPoolExecutor(max_workers=workers) as pool:
            bodies = list(pool.map(download, wanted))
    except (ClientError, BotoCoreError) as exc:
        log.error(
            "Reading from S3 failed: bucket=%s last_key=%s after=%.2fs %s",
            bucket, key, time.monotonic() - started, describe_error(exc), exc_info=True,
        )
        raise HTTPException(status_code=502, detail="Reading from S3 failed")

    for (obj, match), body in zip(wanted, bodies):
        try:
            content = json.loads(body)
        except json.JSONDecodeError as exc:
            log.warning("Skipping broken JSON: key=%s error=%s", obj["Key"], exc)
            skipped += 1
            continue  # skip broken files instead of failing the whole request
        sboms.append(
            {
                "name": match.group(1),
                "version": match.group(2),
                "key": obj["Key"],
                "last_modified": obj["LastModified"].isoformat(),
                "sbom": content,
            }
        )
    log.info(
        "GET /sboms ok: returned=%d checked=%d skipped=%d workers=%d list=%.2fs total=%.2fs",
        len(sboms), len(wanted), skipped, workers, listed_at - started, time.monotonic() - started,
    )
    return {"count": len(sboms), "sboms": sboms}


# ---------------------------------------------------------------------------
# /security-report: stores any valid JSON document in the report bucket
# ---------------------------------------------------------------------------
REPORT_PREFIX = "reports/"
REPORT_KEY_PATTERN = re.compile(r"^reports/([^/]+)\.json$")


def report_key(filename: Optional[str]) -> str:
    """Build a unique S3 key: reports/<UTC timestamp>_<sanitized file name>.json."""
    stem = os.path.basename(filename or "").rsplit(".", 1)[0] if filename else ""
    stem = re.sub(r"[^A-Za-z0-9._-]", "-", stem).strip(".-")[:100] or "report"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return f"{REPORT_PREFIX}{stamp}_{stem}.json"


@app.post(
    "/security-report",
    status_code=201,
    summary="Upload a security report (any JSON)",
    description="Validates that the file is JSON and stores it in the report bucket as "
    "reports/<UTC timestamp>_<file name>.json. Existing reports are never overwritten.",
    responses={
        400: {"description": "Not valid JSON"},
        413: {"description": "File larger than 5 MB"},
        500: {"description": "S3_REPORT_BUCKET is not configured"},
        502: {"description": "Upload to S3 failed"},
    },
)
async def upload_security_report(
    file: UploadFile = File(...),
    bucket: str = Depends(get_report_bucket),
    s3=Depends(get_s3),
):
    raw = await file.read(MAX_SIZE_BYTES + 1)
    if len(raw) > MAX_SIZE_BYTES:
        raise HTTPException(status_code=413, detail="File too large (max 5 MB)")
    try:
        json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(status_code=400, detail="File is not valid JSON")
    key = report_key(file.filename)
    try:
        result = s3.put_object(
            Bucket=bucket,
            Key=key,
            Body=raw,
            ContentType="application/json",
            ServerSideEncryption="AES256",
        )
    except (ClientError, BotoCoreError) as exc:
        log.error("Report upload failed: bucket=%s key=%s %s", bucket, key, describe_error(exc), exc_info=True)
        raise HTTPException(status_code=502, detail="Upload to S3 failed")
    log.info("Report uploaded: bucket=%s key=%s bytes=%d", bucket, key, len(raw))
    return {
        "bucket": bucket,
        "key": key,
        "size_bytes": len(raw),
        "s3_version_id": result.get("VersionId"),
    }


@app.get(
    "/security-report",
    summary="List all security reports including their content",
    description="Reads every reports/*.json from the report bucket (newest first) and returns them in one response.",
    responses={
        500: {"description": "S3_REPORT_BUCKET is not configured"},
        502: {"description": "Reading from S3 failed"},
    },
)
def get_security_reports(bucket: str = Depends(get_report_bucket), s3=Depends(get_s3)):
    started = time.monotonic()
    log.info("GET /security-report: listing s3://%s/%s", bucket, REPORT_PREFIX)
    wanted, skipped, key = [], 0, None
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=REPORT_PREFIX):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if not REPORT_KEY_PATTERN.match(key):
                    skipped += 1
                    continue  # ignore folder placeholders and foreign files
                wanted.append(obj)

        def download(obj):
            try:
                return s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            except (ClientError, BotoCoreError) as exc:
                log.error("Download failed: key=%s %s", obj["Key"], describe_error(exc))
                raise

        workers = min(MAX_WORKERS, len(wanted)) or 1
        with ThreadPoolExecutor(max_workers=workers) as pool:
            bodies = list(pool.map(download, wanted))
    except (ClientError, BotoCoreError) as exc:
        log.error("Reading reports failed: bucket=%s last_key=%s after=%.2fs %s",
                  bucket, key, time.monotonic() - started, describe_error(exc), exc_info=True)
        raise HTTPException(status_code=502, detail="Reading from S3 failed")

    reports = []
    for obj, body in zip(wanted, bodies):
        try:
            content = json.loads(body)
        except json.JSONDecodeError as exc:
            log.warning("Skipping broken JSON: key=%s error=%s", obj["Key"], exc)
            skipped += 1
            continue
        reports.append(
            {
                "name": REPORT_KEY_PATTERN.match(obj["Key"]).group(1),
                "key": obj["Key"],
                "size_bytes": obj["Size"],
                "last_modified": obj["LastModified"].isoformat(),
                "report": content,
            }
        )
    reports.sort(key=lambda r: r["key"], reverse=True)  # keys start with a UTC timestamp: newest first
    log.info("GET /security-report ok: returned=%d skipped=%d total=%.2fs", len(reports), skipped, time.monotonic() - started)
    return {"count": len(reports), "reports": reports}
