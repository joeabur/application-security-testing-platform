# application-security-testing-platform

Scope-enforced application security testing service (FastAPI + PostgreSQL) that
runs static scanners (Semgrep), dependency scans (Trivy), dynamic web checks
(OWASP ZAP baseline, Nuclei with a reviewed template allowlist) and a crAPI
BOLA checker against approved lab targets, normalises results into one
[Finding schema](docs/schemas/finding.schema.json), and records every decision
in a tamper-evident audit log.

Status: **M0–M4 complete** (scope enforcement, egress proxy, authenticated job
API, worker, Semgrep + Trivy, ZAP baseline, Nuclei, BOLA, dedup, OWASP
mapping, HTML/PDF reports and real full-lab evidence). The read-only Review
findings were remediated on 2026-12-29 (see
[docs/PLAN.md](docs/PLAN.md) §15).

The only targets in scope are deliberately vulnerable local lab applications
(OWASP Juice Shop, OWASP crAPI, and an owned fixture target) on isolated Docker
networks. No public internet targets are accepted.

## 1. Problem

Small security teams run Semgrep, a dependency scanner, OWASP ZAP and Nuclei as
separate tools with separate outputs. Each tool has its own scope rules, rate
behaviour, finding format and failure modes, and none of them share an audit
trail. Running them "safely" against an approved target means re-checking scope
in four places.

This project is an API-first service that:

1. accepts scan jobs for **pre-approved targets only**;
2. runs each scanner in its own locked-down container behind a single
   allowlisting egress proxy that checks **every request** (including redirects
   and DNS resolution);
3. records a tamper-evident audit log of every scope decision;
4. normalises findings into one schema, deduplicates/merges them and maps them
   to OWASP Top 10:2025 / OWASP API Security Top 10:2023 (unmapped stays
   unmapped);
5. renders self-contained HTML and PDF reports with a "Tests that did not run"
   section and hostile-content escaping.

## 2. Architecture

```mermaid
flowchart LR
    subgraph control["Control plane (FastAPI app host)"]
        api["FastAPI API<br/>auth, jobs, reports"]
        worker["Job worker<br/>argv-only container launcher"]
        pg[("PostgreSQL<br/>jobs, runs, findings, audit log")]
        api --> pg
        worker --> pg
    end

    subgraph scan_net["appsec-scan-net (internal: no gateway, no egress)"]
        scanners["Scanner containers<br/>Semgrep, Trivy, ZAP baseline,<br/>Nuclei, BOLA checker<br/>(no Docker socket, non-root,<br/>read-only rootfs)"]
    end

    proxy["Egress proxy / ScopeGuard<br/>canonicalise URL, resolve+pinned IP,<br/>allowlist, token-bucket rate limit, audit"]

    subgraph lab_net["appsec-lab-net (internal: no gateway, no egress)"]
        juice["OWASP Juice Shop :3000"]
        crapi["OWASP crAPI :80 (profile crapi)"]
        fixture["Owned fixture target :8000<br/>(lab-scope-fixture)"]
    end

    worker -->|"docker run with fixed flags,<br/>images pinned by digest"| scanners
    scanners -->|"HTTP_PROXY / HTTPS_PROXY<br/>(only route out)"| proxy
    proxy -->|"host:port + path + method + resolved IP<br/>must match allowlist"| juice
    proxy -->|"host:port + path + method + resolved IP<br/>must match allowlist"| crapi
    proxy -->|"host:port + path + method + resolved IP<br/>must match allowlist"| fixture
    api -. "loopback UI/API only (127.0.0.1)" .-> operator["Operator / test client"]
    operator -->|"API requests via loopback"| api
```

### Trust boundaries

| Boundary | Trusted side | Untrusted side |
|---|---|---|
| API edge | FastAPI app | CLI clients, uploaded source archives, job parameters |
| Scanner edge | Worker + Docker daemon | Scanner containers processing untrusted source code |
| Egress edge | Egress proxy | Scanner containers' outbound requests (every request re-validated) |
| Lab edge | Proxy | Deliberately vulnerable Juice Shop / crAPI / fixture responses |
| Report edge | Operator browser | Finding text/evidence derived from target content |

The worker's Docker socket access is the most privileged component; scanner
containers never receive it.

## 3. Quick start

Requirements: Python 3.12 (`uv`), Docker/Colima for anything that touches
containers, and a terminal inside this repo folder.

```bash
# 0. Install locked dependencies (one time).
uv sync --frozen

# 1. Fetch the offline Trivy vulnerability database (read-only by default;
#    --apply downloads the ~2 GB bundle into gitignored data/trivy-cache/db/).
scripts/fetch_trivy_db.sh                 # status only
scripts/fetch_trivy_db.sh --apply         # download (requires Docker)

# 2. Start the local lab (egress proxy, fixture target, Juice Shop,
#    loopback UI forwarder on 127.0.0.1:3000).
scripts/lab_up.sh                         # default lab
scripts/lab_down.sh                       # stop when done
scripts/lab_up.sh --with-crapi            # also start crAPI

# 3. Run unit + integration tests (no real lab needed for unit/integration;
#    integration starts its own digest-pinned Postgres container).
uv run pytest tests/unit -q
uv run pytest tests/integration -q

# 4. Run the lab scope-bypass tests (need Docker + the lab stack).
uv run pytest tests/lab -m lab -q

# 5. Real end-to-end (lab stack + Trivy DB + a throw-away Postgres on 127.0.0.1).
#    See docs/runbooks/lab.md §"End-to-end with the real worker".
```

Dynamic scanners are requested by target ID with no upload: `zap` runs against
`lab-juice-shop`, `nuclei` against `lab-scope-fixture` (or another allowlisted
target), and `bola` against `lab-crapi` (start crAPI with
`scripts/lab_up.sh --with-crapi`). The BOLA checker reads its two lab users
from `CRAPI_BOLA_*` environment variables in the worker process; variable
names (never values) are stored in `config/bola_crapi.yaml`. See
[docs/runbooks/lab.md](docs/runbooks/lab.md) §"Dynamic scanners".

The API and worker both live in the `appsec-platform:local` image:

```bash
uv run python -m appsec_platform.api   # FastAPI on 127.0.0.1:8000
uv run python -m appsec_platform.jobs.worker   # claims queued jobs from PostgreSQL
uv run python -m appsec_platform.cli create-token --name operator \
  --scopes jobs:read jobs:write reports:read
```

CLI commands: `create-token`, `revoke-token`, `verify-audit` (verifies the
`audit_events` hash chain).

## 4. Tests

| Suite | Command | Needs Docker | Result (this session) |
|---|---|---|---|
| Unit | `uv run pytest tests/unit -q` | No | 399 passed |
| Integration (Postgres container) | `uv run pytest tests/integration -q` | Yes (Postgres + lab for the 8 real-worker tests) | 76 passed |
| Lab scope bypass | `uv run pytest tests/lab -m lab -q` | Yes (lab stack) | 28 passed |
| Real-worker e2e | `uv run pytest tests/integration/test_real_worker_lab.py -q` | Yes (lab + crAPI + Trivy DB) | 8 passed |
| Lint | `uv run ruff check .` | No | All checks passed |
| Format | `uv run ruff format --check src tests` | No | 99 files already formatted |
| Type check | `uv run mypy src` | No | 62 source files, no issues |

Lab tests are marked `pytest.mark.lab` and **skip** (never pass) with a
`NOT_ASSESSED:` reason when Docker or the lab stack is missing.

### CI

`.github/workflows/ci.yml` runs `uv sync --frozen`, `ruff check`,
`ruff format --check`, `mypy src`, and `pytest tests/unit` (unit only — no
Docker in CI). GitHub Actions and container images are pinned to commit SHAs /
digests.

## 5. Real sample output

The example below is **real output from a live run** (API + worker + digest-pinned
Semgrep and Trivy containers against `tests/fixtures/uploads/good.zip` on the
`lab-juice-shop` target). Timestamps and UUIDs are from one actual run.

Upload a source archive:

```http
POST /api/v1/uploads
Authorization: Bearer ast_<16hex>_<secret>
Content-Type: multipart/form-data

file: good.zip
```

Response (trimmed):

```json
{
  "upload_id": "01a2b1a3-7371-7d58-a4bb-01cf0077020c",
  "sha256": "13b270c7d333882e1031d783f59ce69c1f59e7c3f14633f024d5594ac9892980",
  "size_bytes": 313,
  "original_name": "good.zip",
  "file_count": 2,
  "extracted_bytes": 93
}
```

Create a job:

```http
POST /api/v1/jobs
Authorization: Bearer ast_<16hex>_<secret>

{
  "target_id": "lab-juice-shop",
  "upload_id": "01a2b1a3-7371-7d58-a4bb-01cf0077020c",
  "scanners": ["semgrep", "trivy"]
}
```

Response (`GET /api/v1/jobs/{job_id}` after the worker ran both scanners):

```json
{
  "job": {
    "id": "01a2b1a3-73a3-7300-b411-6ba7c8d77922",
    "target_id": "lab-juice-shop",
    "scanners": ["semgrep", "trivy"],
    "status": "completed"
  },
  "runs": [
    {
      "scanner": "semgrep",
      "status": "completed",
      "exit_code": 1,
      "reason": "1 finding(s)",
      "tool_version": "1.189.0",
      "image_ref": "semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40"
    },
    {
      "scanner": "trivy",
      "status": "completed",
      "exit_code": 0,
      "reason": "no vulnerable packages found",
      "tool_version": "0.77.0",
      "image_ref": "aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
    }
  ],
  "checks": [
    { "check_key": "semgrep:default", "status": "FAIL", "reason": "1 finding(s)" },
    { "check_key": "trivy:default",  "status": "PASS", "reason": "no vulnerable packages found" }
  ],
  "findings_count": 1
}
```

`GET /api/v1/jobs/{job_id}/findings` (one finding, conforming to
`docs/schemas/finding.schema.json`):

```json
{
  "job_id": "01a2b1a3-73a3-7300-b411-6ba7c8d77922",
  "findings": [
    {
      "schema_version": "1.0",
      "title": "python-subprocess-shell-true",
      "description": "subprocess is called with shell=True. Arguments that contain untrusted input can be interpreted by the shell (command injection, CWE-78).",
      "severity": "high",
      "confidence": "unknown",
      "cwe": [78],
      "owasp": [
        { "framework": "owasp-top10-2025", "id": "A05", "name": "Injection" }
      ],
      "cvss": null,
      "location": { "kind": "file", "file_path": "app.py", "line": 4, "column": 12 },
      "sources": [
        {
          "tool": "semgrep",
          "rule_id": "python-subprocess-shell-true",
          "tool_version": "1.189.0",
          "scan_run_id": "01a2b1a3-73a3-70f1-8dac-d2a5c4e7c412",
          "finding_id": "01a2b1a3-7ecb-7db6-9621-89cac2005ff0"
        }
      ],
      "references": [ "https://cwe.mitre.org/data/definitions/78.html" ]
    }
  ]
}
```

`GET /api/v1/jobs/{job_id}/findings` returns **deduplicated** findings (raw
rows stay in PostgreSQL); `findings_count` on the job detail is the
deduplicated count. The OWASP mapping for the Semgrep rule above is applied at
read time from `policy/owasp_map.yaml`, so the M3 run's stored `owasp: []`
now renders as A05 Injection. The report endpoint is
`GET /api/v1/jobs/{job_id}/report?format=html|pdf` (requires `reports:read`);
see §5.2 for a real full-lab run and the checked-in sample reports.

### 5.1 Dynamic scanners — real output

All three jobs below were run through the real API + worker + digest-pinned
scan containers on `appsec-scan-net`, through the egress proxy. None needs an
upload (`upload_id: null`).

**ZAP baseline** — `POST /api/v1/jobs {"target_id":"lab-juice-shop","scanners":["zap"]}`:

```json
{
  "job": { "id": "01a2b662-e8f9-7e95-9313-33df225c0c78", "target_id": "lab-juice-shop",
           "scanners": ["zap"], "upload_id": null, "status": "completed" },
  "runs": [{
    "id": "01a2b662-e8f9-75de-b930-42536e2b44bc", "scanner": "zap",
    "profile": "baseline-passive", "status": "completed", "exit_code": 2,
    "reason": "15 finding(s)", "tool_version": "2.17.1",
    "image_ref": "ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
  }],
  "checks": [{ "check_key": "zap:baseline-passive", "status": "FAIL", "reason": "15 finding(s)" }],
  "findings_count": 15
}
```

The 15 finding instances come from three ZAP alert rules in the baseline
report: `10038` Content Security Policy (CSP) Header Not Set (medium, CWE-693),
`10098` Cross-Domain Misconfiguration (medium, CWE-264) and `10109` Modern Web
Application (info). All 15 instances have distinct stored fingerprints (15
unique fingerprints across 15 instances), so dedup keeps 15 findings. Example
finding
(trimmed; `evidence` is empty for this alert, `remediation` and `references`
are populated from ZAP):

```json
{
  "title": "Content Security Policy (CSP) Header Not Set",
  "severity": "medium",
  "confidence": "high",
  "cwe": [693],
  "target": { "target_id": "lab-juice-shop", "scheme": "http", "host": "juice-shop", "port": 3000 },
  "location": { "kind": "endpoint", "url": "http://juice-shop:3000/ftp", "method": "GET" },
  "sources": [{ "tool": "zap", "tool_version": "2.17.1", "rule_id": "10038",
                "scan_run_id": "01a2b662-e8f9-75de-b930-42536e2b44bc" }]
}
```

**Nuclei** — `POST /api/v1/jobs {"target_id":"lab-scope-fixture","scanners":["nuclei"]}`:

```json
{
  "job": { "id": "01a2b663-8a23-72dc-87c3-194fa9559364", "target_id": "lab-scope-fixture",
           "scanners": ["nuclei"], "upload_id": null, "status": "completed" },
  "runs": [{
    "scanner": "nuclei", "profile": "bundled-allowlist", "status": "completed",
    "exit_code": 0, "reason": "1 finding(s)", "tool_version": "3.11.1",
    "image_ref": "projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
  }],
  "checks": [{ "check_key": "nuclei:bundled-allowlist", "status": "FAIL", "reason": "1 finding(s)" }],
  "findings_count": 1
}
```

The only finding comes from the reviewed lab template
`rules/nuclei/lab-fixture-ok.yaml` (sha256 pinned in
`rules/nuclei/allowlist.yaml`), which matched the owned fixture's `/ok`
endpoint; no other template is mounted into the container.

Example finding (trimmed):

```json
{
  "title": "Lab Fixture OK Marker",
  "description": "Harmless lab-only check that matches the fixture's OK marker.",
  "severity": "low",
  "confidence": "unknown",
  "location": { "kind": "endpoint", "url": "http://test-target:8000/ok", "method": "GET" },
  "evidence": {
    "notes": "template: lab-fixture-ok\ntags: lab, fixture",
    "request_redacted": "GET /ok HTTP/1.1\r\nHost: test-target:8000\r\n...",
    "response_redacted": "HTTP/1.0 200 OK\r\n...\r\n{\"ok\": true, \"path\": \"/ok\"}"
  },
  "sources": [{ "tool": "nuclei", "tool_version": "3.11.1", "rule_id": "lab-fixture-ok" }]
}
```

**BOLA** — `POST /api/v1/jobs {"target_id":"lab-crapi","scanners":["bola"]}` with
the four `CRAPI_BOLA_*` lab credentials exported in the worker environment:

```json
{
  "job": { "id": "01a2b663-8c61-7662-89f8-056eae6e8a0f", "target_id": "lab-crapi",
           "scanners": ["bola"], "upload_id": null, "status": "completed" },
  "runs": [{
    "scanner": "bola", "profile": "crapi-bola", "status": "completed", "exit_code": 0,
    "reason": "1 finding(s)", "tool_version": "3.12.16",
    "image_ref": "python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
  }],
  "checks": [{ "check_key": "bola:crapi-bola", "status": "FAIL", "reason": "1 finding(s)" }],
  "findings_count": 1
}
```

The owner user's `GET /identity/api/v2/vehicle/vehicles` listed vehicle uuid
`1929186d-…`; the attacker user then requested
`GET /identity/api/v2/vehicle/<that uuid>/location` and received HTTP 200 with
the owner's `carId`, `email`, `fullName` and `vehicleLocation`. The stored
finding keeps only masked identifiers and redacted evidence. Example finding
(trimmed):

```json
{
  "title": "Another user's vehicle location is readable (BOLA)",
  "severity": "high",
  "confidence": "high",
  "cwe": [639],
  "target": { "target_id": "lab-crapi", "scheme": "http", "host": "crapi-web", "port": 80 },
  "location": {
    "kind": "endpoint",
    "url": "http://crapi-web:80/identity/api/v2/vehicle/1929186d…/location",
    "method": "GET"
  },
  "evidence": {
    "notes": "rule: bola:crapi-object-read; attacker token read an object owned by the owner user; object identifiers masked to the first 8 characters + '…'; object id: 1929186d…; response object id: 1929186d…",
    "request_redacted": "GET /identity/api/v2/vehicle/1929186d…/location HTTP/1.1\nHost: crapi-web:80\nAccept: application/json\nAuthorization: [REDACTED]\n",
    "response_redacted": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\n  \"carId\": \"1929186d…\",\n  \"email\": \"[REDACTED_EMAIL]\",\n  \"fullName\": \"[REDACTED]\",\n  \"vehicleLocation\": {\n    \"latitude\": \"[REDACTED]\",\n    \"longitude\": \"[REDACTED]\"\n  }\n}"
  },
  "sources": [{ "tool": "bola", "tool_version": "3.12.16", "rule_id": "crapi-object-read" }]
}
```

When the `CRAPI_BOLA_*` variables are missing, the same BOLA job completes with
the run and check `NOT_ASSESSED` (`bola_user_config_missing`), `exit_code: null`
and 0 findings — never `PASS`. Real outputs captured from these runs are kept
under `data/m3-samples/` (gitignored) in the working copy used for this text.

### 5.2 Full lab run and reports — real output

Two jobs were created through the authenticated API, claimed and executed by
the real worker (digest-pinned Semgrep, Trivy, ZAP baseline, Nuclei and BOLA
containers on `appsec-scan-net` through the egress proxy), and their reports
were requested from `GET /api/v1/jobs/{job_id}/report?format=html|pdf`:

| Job | Target | Upload | Scanners | Result |
|---|---|---|---|---|
| `01a2bb5d-62bf-76bd-9a9a-4532c25968ad` | `lab-juice-shop` | `vulnerable_dependencies.zip` | semgrep, trivy, zap, nuclei, bola | 70 dedup findings (raw 70); 1 `NOT_ASSESSED` check |
| `01a2bb5e-259f-7730-9141-486bd161d1ec` | `lab-crapi` | `good.zip` | semgrep, trivy, zap, nuclei, bola | 8 dedup findings (raw 8); all checks ran |

The rendered sample reports are checked in under
[`docs/samples/`](docs/samples/):

- [`juice-shop-report.html`](docs/samples/juice-shop-report.html) / [`juice-shop-report.pdf`](docs/samples/juice-shop-report.pdf)
- [`crapi-report.html`](docs/samples/crapi-report.html) / [`crapi-report.pdf`](docs/samples/crapi-report.pdf)

These files were produced by the real-lab integration tests (API + real worker):

```bash
APPSEC_SAMPLES_DIR=docs/samples \
  uv run pytest tests/integration/test_real_worker_lab.py -k real_full_lab -q
```

From the rendered **Juice Shop** report:

```text
Summary
  Findings: 70 deduplicated (raw rows: 70).
  Unmapped to an OWASP category: 35.
  By severity: critical 6, high 17, medium 36, low 6, info 5, unknown 0
  By OWASP category: A01 Broken Access Control 10, A02 Security Misconfiguration 10,
                     A04 Cryptographic Failures 4, A05 Injection 11
Tests that did not run
  bola:crapi-bola   NOT_ASSESSED   bola_target_unsupported   2026-12-28T06:36:29.290694Z
Checks
  nuclei:bundled-allowlist FAIL (1 finding(s))
  semgrep:default        PASS (no findings)
  trivy:default          FAIL (54 vulnerability finding(s))
  zap:baseline-passive   FAIL (15 finding(s))
  bola:crapi-bola        NOT_ASSESSED (bola_target_unsupported)
Tool versions and pinned images
  semgrep 1.189.0, trivy 0.77.0, zap 2.17.1, nuclei 3.11.1 (all by digest); BOLA not run
```

From the rendered **crAPI** report:

```text
Summary
  Findings: 8 deduplicated (raw rows: 8).
  Unmapped to an OWASP category: 5.
  By severity: critical 0, high 2, medium 2, low 3, info 1, unknown 0
  By OWASP category: API1 Broken Object Level Authorization 1,
                     A02 Security Misconfiguration 1, A05 Injection 1
Tests that did not run
  All configured checks ran; none reported ERROR or NOT_ASSESSED.
Checks
  semgrep:default        FAIL (1 finding(s))
  trivy:default          PASS (no vulnerable packages found)
  zap:baseline-passive   FAIL (5 finding(s))
  nuclei:bundled-allowlist FAIL (1 finding(s))
  bola:crapi-bola        FAIL (1 finding(s))
```

The Juice Shop BOLA check is reported as `NOT_ASSESSED`
(`bola_target_unsupported`) rather than silently skipped, and the synthetic
`CRAPI_BOLA_*` credential values never appear in the findings, HTML or PDF
(asserted in the lab test). The excerpts above are trimmed and flatten table
rows for readability. With the API and worker running (see
[docs/runbooks/lab.md](docs/runbooks/lab.md)), a report is downloaded with:

```bash
curl -sS -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8000/api/v1/jobs/$JOB_ID/report?format=html" -o report.html
curl -sS -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8000/api/v1/jobs/$JOB_ID/report?format=pdf" -o report.pdf
```

Response headers include
`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'`,
`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer` and `Cache-Control: no-store`. Every report
request is audited (`report.requested`).

## 6. Mocked vs real testing

| What | How it is tested | Real? |
|---|---|---|
| URL canonicalisation, scope allowlist, bypass cases | Unit tests with passing/failing fixtures | Mocked (no network) |
| Egress proxy decisions, rate limits, audit | Unit tests with injectable resolver | Mocked (no network) |
| Upload validation (hostile zip fixtures) | Unit tests | Mocked (filesystem only) |
| Semgrep / Trivy adapters | Unit tests against captured pinned-tool output | Fixtures from real tools |
| ZAP / Nuclei adapters, proxy-failure detection | Unit tests against captured pinned-tool output and captured failure logs | Fixtures from real tools |
| Nuclei template allowlist | Unit tests: tampered hash, missing file, id mismatch, traversal, non-http protocol, Interactsh use all rejected before the runner is called | Mocked (temporary allowlist files) |
| crAPI BOLA checker | Unit tests with an injected fake crAPI API + real captured outcome fixture; PASS/FAIL/ERROR/NOT_ASSESSED cases | Mocked transport (real JSON fixture) |
| Evidence redaction and byte caps | Unit tests with seeded canary tokens and id masking | Mocked (no network) |
| Dedup/merge rules: same rule from two tools → one finding with two sources; different target/param → distinct; deterministic primary; unaliased rules never merged | `tests/unit/test_dedup.py` with `tests/fixtures/dedup/` passing and invalid fixtures | Mocked (fixtures, no containers) |
| Rule alias policy validation | Unit tests on `policy/rule_aliases.yaml` + invalid fixtures (version, self-alias, duplicate priority, missing file) | Fixtures |
| OWASP Top 10:2025 / API Top 10:2023 mapping, rule-before-CWE, unmapped stays unmapped, strict map validation | `tests/unit/test_owasp_map.py` with `tests/fixtures/owasp/` passing and invalid fixtures | Fixtures + real `policy/owasp_map.yaml` |
| HTML escaping: hostile `<script>`, `<img onerror>`, `<iframe>`, `<svg onload>`, CSS `url()`, template syntax `{{7*7}}`, `javascript:` URLs | `tests/unit/test_reports.py` checks tag/attribute whitelist, no `|safe`, CSP meta (`frame-ancestors 'none'`); local canary HTTP server records zero requests | Mocked (canary server) |
| Scanner-controlled symlinks in the bind-mounted output directory | `tests/unit/test_execution.py` symlinked tool output/log/artifact-dir fixtures vs regular-output passing fixture; `tests/unit/test_docker_argv.py` asserts the mount is the `out/` subdirectory | Mocked runner (filesystem only) |
| Proxy audit sink failure on allowed HTTP/CONNECT | `tests/unit/test_proxy.py` failing-sink fixture (503, no upstream connection) vs working sink; forwarding event recorded before upstream | Mocked connector (no network) |
| Subprocess output bounded drain | `tests/unit/test_runner.py` writes 10 MiB to stdout and stderr with a small cap; completes without deadlock and keeps only the cap | Real subprocess |
| PDF no-network / no-active-content | `tests/unit/test_reports.py` renders from same sanitised context; canary server zero hits; asserts no `/JavaScript`, `/JS`, `/URI`, `/OpenAction`, `/Annots`, `/Launch`, `/EmbeddedFile` | Pure-Python ReportLab (no browser) |
| "Tests that did not run" section includes every `ERROR`/`NOT_ASSESSED` with reason/timestamp | `tests/unit/test_reports.py` + `tests/integration/test_api.py` | Fixtures + API |
| Report service redaction, dedup/OWASP counts, audit summary | `tests/unit/test_reports.py` with seeded canary tokens; audit summary excludes `report.requested` | Mocked |
| Report endpoint auth, headers, 422/404/500 + deny audit, dedup findings via API | `tests/integration/test_api.py` | Real FastAPI app + Postgres |
| DB models, migrations, audit chain | Integration tests against digest-pinned Postgres | Real Postgres container |
| Auth, jobs, uploads, rate limits via API | Integration tests with TestClient | Real FastAPI app + Postgres |
| Scanner container flags (all five scanners) | Unit tests on argv + lab tests via `docker inspect` | Real Docker containers |
| Direct-access bypass (no route, no DNS) | Lab tests from a probe container | Real Docker network |
| Proxy allow/block/redirect/429/audit chain | Lab tests through running proxy | Real proxy + lab targets |
| Real Semgrep + Trivy containers end-to-end | `tests/integration/test_real_worker_lab.py` | Real pinned images + Trivy DB |
| Real ZAP baseline vs Juice Shop, Nuclei vs fixture, BOLA vs crAPI | `tests/integration/test_real_worker_lab.py` | Real pinned images + proxy + lab targets |
| Full 5-scanner lab run + HTML/PDF report rendering vs Juice Shop and crAPI | `test_real_full_lab_juice_shop_report`, `test_real_full_lab_crapi_report` in `tests/integration/test_real_worker_lab.py`; samples in `docs/samples/` | Real pinned images + proxy + lab targets + API + Postgres |

Every check has at least one **passing fixture** and one **failing fixture**;
error/lack-of-permission results are `ERROR` or `NOT_ASSESSED`, never `PASS`.

## 7. Limitations (v1)

- **In-memory API rate limits** (`ApiRateLimiter`): per-process only; not shared across worker/API instances. Bucket maps are bounded LRU caches (4096 keys per map) so attacker-chosen token ids/client keys cannot grow memory without bound; invalid-token attempts are limited per client key only after token verification fails, so a wrong secret cannot consume a real token's bucket. Residual risk, accepted and documented in `docs/THREAT_MODEL.md`.
- **Split audit chains**: proxy JSONL audit log is hash-chained separately from the `audit_events` DB table; they are not yet merged into one chain.
- **HTTPS host-level only**: plain HTTP lab targets only. `CONNECT` tunnels expose host/port, not path or method (no TLS interception).
- **Dedup aliases are curated and empty by default**: `policy/rule_aliases.yaml` sets source priority (`semgrep`, `trivy`, `zap`, `nuclei`, `bola`) but currently defines no cross-tool aliases, so the same issue reported by two tools under different rule IDs stays two findings (same-fingerprint rows from one rule are merged, source priority picks the deterministic primary). Adding an alias is a reviewed policy change; unknown tools/rules keep `<tool>:<rule_id>` and are never merged across tools.
- **OWASP mapping covers reviewed rules/CWEs only**: `policy/owasp_map.yaml` maps the reviewed rule keys (Semgrep shell=True/eval, ZAP 10038/10098, BOLA object read) and a small CWE set to Top 10:2025 / API Top 10:2023. Anything else is rendered as **Unmapped** (35 of 70 Juice Shop findings and 5 of 8 crAPI findings in the sample run) — never guessed.
- **PDF is a pure-Python ReportLab fallback, not a browser engine**: WeasyPrint's native pango/cairo libraries were not installed and no system package was added. The PDF is generated from the same sanitised report context/model as the HTML (not by parsing HTML in a browser), with escaped paragraph text, plain-text evidence blocks, no remote assets, no hyperlinks/annotations, no JavaScript/embedded files, and no network access (canary-tested). Layout is a single-column A4 document with built-in fonts only (Helvetica/Courier).
- **Report contents are read-time derived**: `GET /jobs/{id}/findings` and reports dedup/map stored raw rows at read time; the database keeps raw scanner findings. `findings_count` on job detail is the deduplicated count. The report's scope audit summary excludes `report.requested` so downloading a report does not change the summary shown in that report.
- **HTML report is a static document**: no JavaScript, remote fonts or images; inline CSS only, CSP meta plus response headers (`default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'` and `X-Frame-Options: DENY`). References are rendered as links only when they match `^https?://\S+$`; everything else is shown as text.
- **Shared host uid**: scanner containers run as `$(id -u):$(id -g)` and the worker refuses to build scanner argv when its uid or gid is 0. Only `data/runs/<run_id>/out/` is mounted read-write into the scanner; worker logs and BOLA config live in the parent directory outside that mount. Tool output is read with `O_NOFOLLOW` + regular-file/size checks and worker logs are written with `O_NOFOLLOW`, so a symlink planted by a compromised scanner is never followed.
- **Trivy DB is unsigned / refresh cadence**: the offline DB bundle is fetched by the digest-pinned Trivy image; `metadata.json` records `NextUpdate` (2026-12-27T07:15Z for the captured DB).
- **ZAP is baseline (passive) only**: `zap-baseline.py` (spider + passive checks) runs through the egress proxy; the optional ZAP active profile is **not implemented** — ZAP sends no attack requests in v1. Baseline starts from the allowlist-derived target URL and follows links the proxy permits.
- **Nuclei runs only reviewed, bundled templates**: templates live in `rules/nuclei/`, are pinned by sha256 in `rules/nuclei/allowlist.yaml` (id/file/sha256/reviewed/reason), and only listed files are mounted read-only. Template updates and registry downloads are disabled; `-ni` disables Interactsh callbacks. No community template set is used.
- **BOLA check is crAPI vehicle-location specific**: only target `lab-crapi` is supported (`bola_target_unsupported` otherwise) and only the cross-user `GET /identity/api/v2/vehicle/{object_id}/location` read is checked. Lab users come from `CRAPI_BOLA_*` environment variables in the worker process (names only in `config/bola_crapi.yaml`); missing variables or missing proxy wiring produce `NOT_ASSESSED`, never `PASS`.
- **Dynamic target URLs are allowlist-derived**: scheme/host/port come from the allowlist entry, with `/` or the first allowed path prefix as the start URL. Job input cannot supply an arbitrary URL, Host header or header. BOLA preflight validates every endpoint against `ScopeGuard` before the checker container is launched.
- Scanner images and GitHub Actions pinned by digest/SHA; `uv.lock` locks Python deps.

## 8. Security

See [SECURITY.md](SECURITY.md) for how to report issues, what is in and out of
scope, and known limitations. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
for the threat model, abuse cases S1–S10, A1–A11, D1–D7 and C1–C5, and
accepted residual risks.

License: [MIT](LICENSE) — Copyright (c) 2026 Joseph Mark.
