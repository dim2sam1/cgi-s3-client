# SBOM Upload API

REST API that validates a CycloneDX SBOM and stores it in S3.

- Base URL (local): `http://localhost:8000`
- Interactive docs (Swagger UI): `/docs`
- Machine-readable spec: [`openapi.json`](openapi.json) (OpenAPI 3.1)
- Authentication: none. Do not expose this API beyond localhost without adding one.

## Configuration

| Variable | Required | Description |
|---|---|---|
| `S3_BUCKET` | yes | Target bucket name |
| `AWS_REGION` | yes | Region of the bucket. A variable already set in the environment overrides `.env`. |
| `AWS_PROFILE` | no | Named AWS profile. Not needed when an IAM role provides credentials. |

Values are read from the environment or from a `.env` file. AWS credentials are never part of
the API: boto3 resolves them itself (environment variables, profile/SSO, or IAM role).
The identity needs `s3:PutObject` on `arn:aws:s3:::<bucket>/sboms/*`.

## Endpoints

### `GET /health`

Liveness check.

**Response `200`**
```json
{ "status": "ok" }
```

---

### `GET /sboms`

Returns all stored SBOMs including their full content in one response.

**Behavior**
- Lists all objects under `sboms/` in the bucket (paginated internally, so there is no 1000-object limit).
- Only keys matching `sboms/<name>/<version>.cdx.json` are returned. Folder placeholders and other files are ignored.
- Files that are not valid JSON are skipped.
- Only the current S3 version of each object is returned.
- There is no pagination in the response. This is meant for a small number of SBOMs.

**Example**
```bash
curl http://localhost:8000/sboms
```

**Response `200`**
```json
{
  "count": 1,
  "sboms": [
    {
      "name": "core-banking-suite",
      "version": "12.4.1",
      "key": "sboms/core-banking-suite/12.4.1.cdx.json",
      "last_modified": "2025-01-15T10:00:00+00:00",
      "sbom": { "bomFormat": "CycloneDX", "specVersion": "1.5", "...": "..." }
    }
  ]
}
```
An empty bucket returns `{ "count": 0, "sboms": [] }`.

**Errors**: `500` if `S3_BUCKET` is not set, `502` (`Reading from S3 failed`) if S3 cannot be read.
The identity needs `s3:ListBucket` on the bucket and `s3:GetObject` on `sboms/*`.

---

### `POST /sboms`

Uploads one CycloneDX SBOM (JSON).

**Request**: `multipart/form-data`

| Field | Type | Required | Description |
|---|---|---|---|
| `file` | file | yes | CycloneDX SBOM in JSON format, max 5 MB |

**Validation**
1. The file is valid JSON (UTF-8).
2. `bomFormat` equals `"CycloneDX"`.
3. `metadata.component.name` and `metadata.component.version` exist. Each may contain only
   letters, digits, `.`, `_`, `-` (max 128 characters). This keeps the S3 key safe.

**S3 object**
- Key: `sboms/<metadata.component.name>/<metadata.component.version>.cdx.json`
- Content type `application/json`, encryption SSE-S3 (`AES256`).
- Uploading the same name and version again replaces the object. With bucket versioning
  enabled, the previous one is kept as an older version.
- The key comes from the file content, not from the uploaded file name.

**Example**
```bash
curl -F "file=@sboms/core-banking-suite-12.4.1.cdx.json" http://localhost:8000/sboms
```

**Response `201 Created`**
```json
{
  "bucket": "test-sboms",
  "key": "sboms/core-banking-suite/12.4.1.cdx.json",
  "name": "core-banking-suite",
  "version": "12.4.1",
  "s3_version_id": "6c01495c-547c-419f-ad6c-2eee7ffd1ea4"
}
```
`s3_version_id` is `null` when bucket versioning is off.

**Error responses**

All errors have the form `{ "detail": "<message>" }`.

| Status | Cause | Example `detail` |
|---|---|---|
| `400` | File is not JSON | `File is not valid JSON` |
| `400` | JSON is not CycloneDX | `Not a CycloneDX SBOM (bomFormat)` |
| `400` | Name or version missing or invalid | `metadata.component.name is missing or contains invalid characters` |
| `413` | File larger than 5 MB | `File too large (max 5 MB)` |
| `422` | No `file` field in the request (FastAPI validation) | list of field errors |
| `500` | `S3_BUCKET` not set | `S3_BUCKET is not configured` |
| `502` | S3 rejected or could not be reached (no credentials, access denied, wrong bucket or region) | `Upload to S3 failed` |

A `502` hides the cause. Check the credentials, bucket name, region and IAM permission, for
example with the AWS CLI.

## Regenerating `openapi.json`

```bash
source .venv/bin/activate
python -c "import json; from app.main import app; json.dump(app.openapi(), open('docs/openapi.json','w'), indent=2)"
```
The command needs no S3 access or environment variables.
