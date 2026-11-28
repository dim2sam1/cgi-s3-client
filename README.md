# SBOM Upload API

POST a CycloneDX SBOM; it is stored in S3 as `sboms/<name>/<version>.cdx.json`
(name and version come from `metadata.component`).

## Run
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export S3_BUCKET=<your-bucket>
export S3_REPORT_BUCKET=<your-report-bucket>   # for /security-report
export AWS_REGION=eu-central-1      # credentials via aws login / SSO / env vars
uvicorn app.main:app --reload
```

## Use
```bash
curl -F "file=@../sboms/core-banking-suite-12.4.1.cdx.json" http://localhost:8000/sboms
```
Interactive docs: http://localhost:8000/docs

## Test
```bash
pip install -r requirements-dev.txt
pytest
```
Security reports (any JSON):
```bash
curl -F "file=@report.json" http://localhost:8000/security-report
curl http://localhost:8000/security-report
```
