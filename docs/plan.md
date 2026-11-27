**Implementation Plan - Patch-Radar on the SBOM query API**

**Problem Statement:**
Rank the affected (application, component) pairs from 4 CycloneDX SBOMs (53 components, 27 with a CPE) against CISA KEV and NVD, using a deterministic, explainable score. Draft change requests for the top 3 for a human to approve. Expose the data through a filterable FastAPI layer that other tools can call later. The agent never patches or approves anything.

**Requirements (from the user's answers):**
- External dataset: CISA KEV fetched live and cleaned in-project, plus NVD CPE lookups for components with a CPE. Later EPSS, OSV, CERT-Bund.
- Matching: CPE first, then name fallback, each match labelled with its confidence.
- Stack: Python, FastAPI (extend /workshop/s3-client), Streamlit UI, library usable by other code.
- SBOM storage: ONE S3 bucket (S3_BUCKET), layout sboms/<name>/<version>.cdx.json, written by the existing POST /sboms. Do not change that endpoint's behaviour (only add the post-upload background task in Task 7).
- Code location: new `patch_radar/` package next to `app/` in /workshop/s3-client, sharing .env, tests and docs.
- Scope: both API and Streamlit UI. Plan assumptions for the data gaps: 4 applications x 53 components is the inventory, fictional `system_context.csv` (fictional=true), top 3 = (application, CVE) cases after sibling deduplication, approval roles come from system_context.csv (owner team, plus CAB for criticality >= 4). The 30-system list is not available.
- Trigger: option b. Manual run (`python -m patch_radar run`, UI "Run" button, from cache by default, `--refresh` forces a feed refresh) plus a background task after POST /sboms succeeds that updates only that application. No scheduled refresh and no S3 events in v1. Change drafts are only started by a person.

**Background:**
- /workshop/sboms holds 4 CycloneDX 1.5 files: core-banking-suite 12.4.1 (16 components), sepa-payment-engine 7.1.3 (14), fraud-detection-engine 4.0.0 (12), online-banking-portal 5.2.0 (11). Ecosystems: Maven, PyPI, npm. All have purl, version, licenses and a `dependencies` graph. 27 have a CPE. Maven components have a `group`. No `vulnerabilities` section.
- KEV has cveID, vendorProject, product, dateAdded, dueDate, knownRansomwareCampaignUse, requiredAction. It has NO versions, so a KEV hit means "this product has a known-exploited CVE", not "this version is affected".
- CPEs are coarse: log4j-api and log4j-core share cpe apache:log4j, and spring-core, spring-beans and spring-web share vmware:spring_framework. Sibling components collapse into one (app, CVE) case.
- /workshop/treffer.json is an existing matching result: 0 matches, 53 components without product match, 24 advisories without matchable product, and the note "Kein Treffer bedeutet keine Entwarnung". Treat zero hits as a possible blind spot, not as safety.
- Existing s3-client: app/main.py (upload, 5 MB limit, SAFE_PART name check, SSE-S3), tests/test_upload.py, docs/API.md, docs/openapi.json, .env/.env.example, requirements.txt, requirements-dev.txt. Follow its style and keep its tests green.
- Mockbank (/workshop/mockbank) is NOT a target in this plan.

**Architecture:**
- `patch_radar/` library of pure stages: ingest_sbom, assess_criticality, ingest_feeds, match, prioritise, draft_changes, evaluate. CSV/JSON files (Patch-Radar section 5 layout: data/, raw/, out/) are serialisations of the stage outputs.
- `SbomSource` interface with `LocalFolderSource` (offline demo/tests, reads /workshop/sboms) and `S3Source` (lists sboms/ in S3_BUCKET).
- FastAPI in app/ is a thin layer over the library. Streamlit UI calls the library directly.
- Feed snapshots (raw/kev.json, raw/nvd/*.json) are cached and committed so the demo and tests run offline.

**Design principles (must hold):**
- A KEV-only hit is never version-confirmed. `version_confirmed` (weight 1.0) only when an NVD range check returns `affected`. Product-level = 0.8, name-only = 0.6.
- Run all match layers (purl, CPE, name), record each, and use the highest-confidence one for the score. Names scoring 80-89 go to "needs review" and never count as automatic hits. Score >= 90 or an alias entry counts.
- Every match carries `match_level`, `version_check` (affected|not_affected|unknown), `version_verified` and evidence[] with source, field, value and URL.
- Priority score: exploitation (KEV 40, +5 ransomware; else EPSS >= 0.5 = 25, >= 0.1 = 15, >= 0.01 = 5) + severity (CVSS x 1.5, max 15) + exposure (internet 15, partner 10, internal 5) + criticality (combined/25 x 20), multiplied by match confidence. The maximum is 95, so document it as 0-95 or rescale to 100.
- Tie-breaks: earlier KEV dueDate, older dateAdded/published, higher app_criticality, cve_id ascending. Same input must always give identical output.
- Criticality assessment runs before CVE data is used and never filters components out. Application criticality 1-5 (business function only, fictional and editable), component criticality = role base (3/2/1) + 1 if direct + 1 if used by >= 2 apps, capped at 5. "Direct" means listed under the root application's `dependsOn` in the SBOM dependency graph. LLM may only suggest missing roles (source=llm, reviewed=false).
- Change drafts: structured fields set deterministically, LLM writes prose only from supplied evidence, JSON-schema validation, status always "DRAFT – awaiting human approval", no apply or approve action anywhere. The LLM model ID is a config value (verify it before use).
- Ground truth (`data/ground_truth.csv`) is labelled BEFORE looking at matcher output, peer-checked, and includes adversarial non-matches. Report name-only matches separately.
- Canary and coverage: a known-vulnerable canary (log4j-core 2.14.1 must hit CVE-2021-44228 if present in the CVE data) must pass or the run shows a warning. Report unmatched component count, unmatched advisory count, version_check=unknown count and feed age, in `evaluate` and the UI. A failing canary or very low coverage must not display a clean ranking.
- Feeds: TTL cache, stale-cache fallback when the fetch fails, always show data timestamps. NVD API key from env (rate limit 5 per 30 s without a key), cache every response.
- Security: no real bank data, no secrets in code or logs, no write actions on systems, the API stays localhost-only without authentication (state this in docs/API.md).

**Task Breakdown** (write tests first, each task is a demoable increment, keep existing tests green)

**Task 1: Schemas, SbomSource and ingest_sbom**
- Objective: typed, normalised inventory from the SBOMs.
- Guidance: pydantic models Component, Vulnerability, Match, ChangeDraft (Patch-Radar section 5 fields). `SbomSource` with `LocalFolderSource` and `S3Source` (boto3, same env config as app/main.py). Parse name, version, ecosystem, group, purl (packageurl-python), CPE vendor/product, licenses, direct/transitive flag and fan-in from the dependency graph. Reject non-CycloneDX input with a clear error. Write data/components.csv.
- Tests: all 4 fixtures give 53 rows and 27 with a CPE, direct/transitive rule, malformed input, S3Source with a fake client.
- Demo: `python -m patch_radar ingest` prints/saves the inventory.

**Task 2: assess_criticality**
- Objective: criticality before any CVE data.
- Guidance: fictional data/system_context.csv (one row per app: environment, exposure, criticality inputs, owner team, maintenance window, fictional=true), data/component_roles.csv (name, ecosystem, role, source, reviewed), the section 6 rules, combined = app x component with criticality_reason. Write data/inventory_criticality.csv.
- Tests: top and bottom entries match the rule table (compute, do not hard-code the "11 distinct values" claim), unknown roles flagged unreviewed, no component is dropped.
- Demo: the criticality table with no CVE data loaded.

**Task 3: KEV ingest, cache and name matching**
- Objective: first hit list from KEV.
- Guidance: fetch the CISA KEV JSON with httpx into raw/kev.json with TTL and stale fallback, normalise vendorProject/product, data/aliases.csv (e.g. log4j-core <-> Apache Log4j2), rapidfuzz name layer with the thresholds above. Create data/ground_truth.csv first from KEV/NVD/OSV evidence. Add GET /kev/status and POST /kev/refresh (API wiring can follow in Task 6, but the library function lands here).
- Tests: cache-only mode, stale fallback, malformed KEV records skipped, log4j-core matches "Apache Log4j2", false-positive guard (short or generic names must not match).
- Demo: `python -m patch_radar match --kev-only` lists hits with confidence.

**Task 4: NVD CPE lookups and version ranges**
- Objective: version-aware hits.
- Guidance: look up about 20 unique CPEs for the 27 components, cache raw/nvd/*.json, check versionStart*/End* with `univers` (Maven, npm, PyPI), set version_check, record unknown when a range cannot be parsed. Collapse sibling components per (app, CVE). Write data/vulns.json and data/matches.json.
- Tests: affected and not-affected versions for log4j and spring, sibling collapse, unparseable range gives unknown, cache-only run works offline.
- Demo: the hit list with version-checked matches.

**Task 5: prioritise**
- Objective: deterministic ranking with justification.
- Guidance: factor scoring, tie-breaks, justification template (filled from factor columns, no LLM), data/ranked_hits.csv with factor columns.
- Tests: two runs produce byte-identical CSVs, KEV beats non-KEV with other factors equal, every ranked row has at least one evidence entry with a source URL, score range documented.
- Demo: ranked_hits.csv with a 1-2 sentence justification per row.

**Task 6: FastAPI query layer**
- Objective: filterable API over the library.
- Guidance: keep POST /sboms unchanged. Add GET /components (filters: app, name, version, ecosystem, license, group, has_cpe, kev, confidence, cve, ransomware, due_before; sort, limit, offset, total), GET /matches, GET /ranking, GET /kev/status, POST /kev/refresh. Responses include version_verified and data timestamps. Configure the source via env (local folder or S3). Update docs/API.md and regenerate docs/openapi.json.
- Tests: TestClient with LocalFolderSource and a fake S3, combined filters, pagination, error format { "detail": ... }.
- Demo: `curl '/components?kev=true&app=sepa-payment-engine'`.

**Task 7: Triggers**
- Objective: runs start themselves after an upload and on demand.
- Guidance: `python -m patch_radar run` (cache by default, --refresh to force), a hook for the UI "Run" button, and a FastAPI BackgroundTask after a successful put_object in POST /sboms that re-ingests and re-matches only that application and recomputes the ranking. Add a run lock so overlapping runs cannot corrupt cache or outputs, a run-status endpoint or field (last run time, result, error), and log failures without changing the upload's 201 response. No scheduler, no S3 events, drafts never auto-start.
- Tests: uploading a changed SBOM updates that application's ranking and leaves other applications' rows unchanged, overlapping runs do not corrupt outputs, upload still returns 201 when the background task fails.
- Demo: upload a modified SBOM and see the ranking change without restarting.

**Task 8: draft_changes**
- Objective: change-request drafts for the top 3 (application, CVE) cases, started on demand by a person.
- Guidance: deterministic fields (system, vulnerability, priority score, maintenance window, required approvals), LLM prose for risk, measure, test plan (include exploit preconditions) and fallback, only from supplied evidence, JSON schema validation, Markdown render to out/change_drafts/CR-*.json and .md, status "DRAFT – awaiting human approval".
- Tests: LLM mocked, all 8 required fields present and non-empty, status is DRAFT, invalid LLM output is rejected, no field is invented outside the evidence.
- Demo: three rendered drafts.

**Task 9: Streamlit UI**
- Objective: show everything with traceability.
- Guidance: ranking table, evidence panel (KEV entry, NVD range, factor points, source links), drafts view with a read-only "Approve: human only" status, a Run button using Task 7, data timestamps, and the canary/coverage warnings.
- Demo: click from a ranked row to its sources and draft.

**Task 10: evaluate (metrics, canary, coverage)**
- Objective: measurable quality.
- Guidance: K1 precision and recall against ground_truth.csv (name-only reported separately), K2 determinism plus monotonicity checks (and a Kendall tau against the team's independent top-5 ranking if available), K3 evidence completeness, K4 draft schema completeness. Add the log4j canary and the coverage report (unmatched components, unmatched advisories, unknown version checks, feed age). Write out/eval_report.json and show it in the UI.
- Tests: metric computation on small fixtures, canary failure produces a warning flag.
- Demo: the metrics tile with targets recall >= 0.9, precision >= 0.8, 100% evidence, 3/3 drafts valid.

**Task 11 (stretch, merge only with passing tests):** EPSS enrichment, OSV purl layer for components without a CPE, days-open overview, Markdown/ticket export, CERT-Bund CSAF, and a scheduled refresh calling POST /kev/refresh.

**Out of scope:** real bank data, non-public vulnerability information, autonomous patching or system changes, automatic approval of changes, mockbank payment-flow tests, authentication (document the localhost-only limit), scanning live hosts, licence compliance.
