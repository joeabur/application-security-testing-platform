# application-security-testing-platform

Scope-enforced application security testing service (FastAPI + PostgreSQL) that
runs static scanners (Semgrep) and dependency scans (Trivy) against approved lab
targets, merges results into one [Finding schema](docs/schemas/finding.schema.json),
and records every decision in a tamper-evident audit log.

Status: **M0–M2 complete** (scope enforcement, egress proxy, authenticated job
API, worker, Semgrep + Trivy). M3 (ZAP/Nuclei/BOLA) and M4 (dedup/OWASP
mapping/reports) are not started — see [docs/PLAN.md](docs/PLAN.md).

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
4. normalises findings into one schema (dedup and OWASP mapping are M4);
5. renders reports (report endpoint is a 501 stub until M4).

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
        scanners["Scanner containers<br/>Semgrep, Trivy<br/>(no Docker socket, non-root,<br/>read-only rootfs)"]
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
| Unit | `uv run pytest tests/unit -q` | No | 236 passed |
| Integration (Postgres container) | `uv run pytest tests/integration -q` | Yes (Postgres) | 63 passed |
| Lab scope bypass | `uv run pytest tests/lab -m lab -q` | Yes (lab stack) | 28 passed |
| Real-worker e2e | `uv run pytest tests/integration/test_real_worker_lab.py -q` | Yes (lab + Trivy DB) | 2 passed |
| Lint | `uv run ruff check src tests` | No | All checks passed |
| Format | `uv run ruff format --check src tests` | No | 77 files formatted |
| Type check | `uv run mypy src` | No | 48 source files, no issues |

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
      "owasp": [],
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

The report endpoint (`GET /api/v1/jobs/{job_id}/report?format=html`) returns
`501 Not Implemented` until M4.

## 6. Mocked vs real testing

| What | How it is tested | Real? |
|---|---|---|
| URL canonicalisation, scope allowlist, bypass cases | Unit tests with passing/failing fixtures | Mocked (no network) |
| Egress proxy decisions, rate limits, audit | Unit tests with injectable resolver | Mocked (no network) |
| Upload validation (hostile zip fixtures) | Unit tests | Mocked (filesystem only) |
| Semgrep / Trivy adapters | Unit tests against captured pinned-tool output | Fixtures from real tools |
| DB models, migrations, audit chain | Integration tests against digest-pinned Postgres | Real Postgres container |
| Auth, jobs, uploads, rate limits via API | Integration tests with TestClient | Real FastAPI app + Postgres |
| Scanner container flags | Lab tests via `docker inspect` | Real Docker containers |
| Direct-access bypass (no route, no DNS) | Lab tests from a probe container | Real Docker network |
| Proxy allow/block/redirect/429/audit chain | Lab tests through running proxy | Real proxy + lab targets |
| Real Semgrep + Trivy containers end-to-end | `tests/integration/test_real_worker_lab.py` | Real pinned images + Trivy DB |

Every check has at least one **passing fixture** and one **failing fixture**;
error/lack-of-permission results are `ERROR` or `NOT_ASSESSED`, never `PASS`.

## 7. Limitations (v1)

- **In-memory API rate limits** (`ApiRateLimiter`): per-process only; not shared across worker/API instances. Residual risk, accepted and documented in `docs/THREAT_MODEL.md`.
- **Split audit chains**: proxy JSONL audit log is hash-chained separately from the `audit_events` DB table; they are not yet merged into one chain.
- **HTTPS host-level only**: plain HTTP lab targets only. `CONNECT` tunnels expose host/port, not path or method (no TLS interception).
- **Findings not yet deduped**: dedup + OWASP mapping deferred to M4. Two tools reporting the same issue produce two findings.
- **Report endpoint is a 501 stub** until M4 (HTML/PDF rendering).
- **Shared host uid**: scanner containers run as `$(id -u):$(id -g)`; output dirs are created by the worker so the non-root container can write.
- **Trivy DB is unsigned / refresh cadence**: the offline DB bundle is fetched by the digest-pinned Trivy image; `metadata.json` records `NextUpdate` (2026-12-27T07:15Z for the captured DB).
- **ZAP, Nuclei, BOLA** not implemented (M3).
- Scanner images and GitHub Actions pinned by digest/SHA; `uv.lock` locks Python deps.

## 8. Security

See [SECURITY.md](SECURITY.md) for how to report issues, what is in and out of
scope, and known limitations. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
for the threat model, abuse cases S1–S10/A1–A11/C1–C5, and accepted residual
risks.

License: [MIT](LICENSE) — Copyright (c) 2026 Joseph Mark.
