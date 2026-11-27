import json
import os

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

os.environ.setdefault("AWS_ACCESS_KEY_ID", "test")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "test")
os.environ["AWS_REGION"] = "eu-central-1"
os.environ["S3_BUCKET"] = "test-sboms"

from app.main import app  # noqa: E402

SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {"component": {"type": "application", "name": "core-banking-suite", "version": "12.4.1"}},
    "components": [],
}


@pytest.fixture
def s3():
    with mock_aws():
        client = boto3.client("s3", region_name="eu-central-1")
        client.create_bucket(
            Bucket="test-sboms",
            CreateBucketConfiguration={"LocationConstraint": "eu-central-1"},
        )
        yield client


def post(data: bytes, name="x.json"):
    return TestClient(app).post("/sboms", files={"file": (name, data, "application/json")})


def test_upload_ok(s3):
    r = post(json.dumps(SBOM).encode())
    assert r.status_code == 201
    assert r.json()["key"] == "sboms/core-banking-suite/12.4.1.cdx.json"
    obj = s3.get_object(Bucket="test-sboms", Key=r.json()["key"])
    assert json.loads(obj["Body"].read())["bomFormat"] == "CycloneDX"


def test_rejects_non_json(s3):
    assert post(b"not json").status_code == 400


def test_rejects_non_cyclonedx(s3):
    assert post(b'{"foo": 1}').status_code == 400


def test_rejects_path_traversal(s3):
    bad = json.loads(json.dumps(SBOM))
    bad["metadata"]["component"]["name"] = "../evil"
    assert post(json.dumps(bad).encode()).status_code == 400


def test_rejects_too_large(s3):
    assert post(b" " * (5 * 1024 * 1024 + 10)).status_code == 413
