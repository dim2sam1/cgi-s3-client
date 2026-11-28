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


def test_get_all_empty(s3):
    r = TestClient(app).get("/sboms")
    assert r.status_code == 200
    assert r.json() == {"count": 0, "sboms": []}


def test_get_all_returns_uploaded(s3):
    post(json.dumps(SBOM).encode())
    other = json.loads(json.dumps(SBOM))
    other["metadata"]["component"].update(name="sepa-payment-engine", version="7.1.3")
    post(json.dumps(other).encode())
    s3.put_object(Bucket="test-sboms", Key="sboms/", Body=b"")  # folder placeholder
    r = TestClient(app).get("/sboms")
    assert r.status_code == 200
    body = r.json()
    assert body["count"] == 2
    assert {s["name"] for s in body["sboms"]} == {"core-banking-suite", "sepa-payment-engine"}
    assert body["sboms"][0]["sbom"]["bomFormat"] == "CycloneDX"


def test_get_all_logs_s3_failure(caplog):
    from botocore.exceptions import ClientError
    from app.main import get_bucket, get_s3

    class FailingPaginator:
        def paginate(self, **kwargs):
            raise ClientError(
                {"Error": {"Code": "ExpiredToken", "Message": "The provided token has expired."},
                 "ResponseMetadata": {"HTTPStatusCode": 400, "RequestId": "REQ123"}},
                "ListObjectsV2",
            )

    class FailingS3:
        def get_paginator(self, name):
            return FailingPaginator()

    app.dependency_overrides[get_s3] = lambda: FailingS3()
    try:
        with caplog.at_level("ERROR", logger="sbom-api"):
            r = TestClient(app).get("/sboms")
    finally:
        app.dependency_overrides.clear()
    assert r.status_code == 502
    assert "code=ExpiredToken" in caplog.text
    assert "request_id=REQ123" in caplog.text


def test_get_all_many_objects_keeps_order_and_skips_broken(s3):
    for i in range(25):
        sbom = {**SBOM, "metadata": {"component": {**SBOM["metadata"]["component"], "name": f"app-{i:02d}"}}}
        s3.put_object(Bucket="test-sboms", Key=f"sboms/app-{i:02d}/1.0.cdx.json", Body=json.dumps(sbom).encode())
    s3.put_object(Bucket="test-sboms", Key="sboms/broken/1.0.cdx.json", Body=b"{not json")
    s3.put_object(Bucket="test-sboms", Key="sboms/", Body=b"")
    body = TestClient(app).get("/sboms").json()
    keys = [s["key"] for s in body["sboms"]]
    assert body["count"] == 25
    assert keys == sorted(keys)  # listing order is preserved by the parallel download
    assert all(s["sbom"]["bomFormat"] == "CycloneDX" for s in body["sboms"])


def test_get_all_returns_502_when_one_download_fails(caplog):
    from botocore.exceptions import ClientError
    from app.main import get_s3

    class Paginator:
        def paginate(self, **kwargs):
            yield {"Contents": [{"Key": f"sboms/a{i}/1.0.cdx.json", "LastModified": __import__("datetime").datetime(2026, 1, 1)} for i in range(5)]}

    class FlakyS3:
        def get_paginator(self, name):
            return Paginator()

        def get_object(self, Bucket, Key):
            if Key == "sboms/a3/1.0.cdx.json":
                raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "GetObject")
            import io
            return {"Body": io.BytesIO(json.dumps(SBOM).encode())}

    app.dependency_overrides[get_s3] = lambda: FlakyS3()
    try:
        with caplog.at_level("ERROR", logger="sbom-api"):
            r = TestClient(app).get("/sboms")
    finally:
        app.dependency_overrides.clear()
    assert r.status_code == 502
    assert "key=sboms/a3/1.0.cdx.json" in caplog.text


def test_s3_client_is_created_once():
    from app.main import get_s3
    assert get_s3() is get_s3()


# --- /security-report -------------------------------------------------------
os.environ["S3_REPORT_BUCKET"] = "test-reports"


@pytest.fixture
def reports():
    with mock_aws():
        client = boto3.client("s3", region_name="eu-central-1")
        client.create_bucket(
            Bucket="test-reports",
            CreateBucketConfiguration={"LocationConstraint": "eu-central-1"},
        )
        yield client


def post_report(data: bytes, name="scan.json"):
    return TestClient(app).post("/security-report", files={"file": (name, data, "application/json")})


def test_report_upload_ok(reports):
    r = post_report(json.dumps({"findings": [1, 2]}).encode(), "trivy scan.json")
    assert r.status_code == 201
    body = r.json()
    assert body["bucket"] == "test-reports"
    assert body["key"].startswith("reports/") and body["key"].endswith("_trivy-scan.json")
    stored = reports.get_object(Bucket="test-reports", Key=body["key"])
    assert json.loads(stored["Body"].read()) == {"findings": [1, 2]}
    assert stored["ServerSideEncryption"] == "AES256"


def test_report_accepts_any_json_type(reports):
    assert post_report(b"[1, 2, 3]").status_code == 201


def test_report_rejects_invalid_json_and_too_large(reports):
    assert post_report(b"{broken").status_code == 400
    assert post_report(b'{"x": "' + b"a" * (5 * 1024 * 1024) + b'"}').status_code == 413
    assert reports.list_objects_v2(Bucket="test-reports").get("KeyCount") == 0


def test_report_same_name_is_not_overwritten(reports):
    k1 = post_report(b"{}", "same.json").json()["key"]
    k2 = post_report(b"{}", "same.json").json()["key"]
    assert k1 != k2
    assert reports.list_objects_v2(Bucket="test-reports")["KeyCount"] == 2


def test_report_filename_is_sanitized(reports):
    key = post_report(b"{}", "../../etc/pass wd?.json").json()["key"]
    assert key.startswith("reports/") and "/" not in key[len("reports/"):] and ".." not in key


def test_report_get_empty_and_newest_first(reports):
    assert TestClient(app).get("/security-report").json() == {"count": 0, "reports": []}
    first = post_report(json.dumps({"n": 1}).encode(), "a.json").json()["key"]
    second = post_report(json.dumps({"n": 2}).encode(), "b.json").json()["key"]
    reports.put_object(Bucket="test-reports", Key="reports/broken.json", Body=b"{nope")
    reports.put_object(Bucket="test-reports", Key="reports/", Body=b"")
    reports.put_object(Bucket="test-reports", Key="other/x.json", Body=b"{}")
    body = TestClient(app).get("/security-report").json()
    assert [r["key"] for r in body["reports"]] == [second, first]
    assert body["count"] == 2 and body["reports"][0]["report"] == {"n": 2}


def test_report_bucket_not_configured(monkeypatch):
    monkeypatch.delenv("S3_REPORT_BUCKET")
    assert TestClient(app).get("/security-report").status_code == 500
    assert post_report(b"{}").status_code == 500


def test_report_s3_failure_gives_502(caplog):
    from botocore.exceptions import ClientError
    from app.main import get_s3

    class BrokenS3:
        def put_object(self, **kwargs):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "PutObject")

    app.dependency_overrides[get_s3] = lambda: BrokenS3()
    try:
        with caplog.at_level("ERROR", logger="sbom-api"):
            r = post_report(b"{}")
    finally:
        app.dependency_overrides.clear()
    assert r.status_code == 502 and "code=AccessDenied" in caplog.text
