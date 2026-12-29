# Lab runbook

Everything here runs locally on the operator workstation with Docker (Colima is
what was verified) and `docker-compose`. No cloud resources and no non-lab
targets are used. The lab targets are deliberately vulnerable: never attach
`appsec-lab-net` to a network with routes to anything else.

## Topology

| Network | Internal | Members |
|---|---|---|
| `appsec-scan-net` (172.31.0.0/24) | yes (no gateway) | `appsec-egress-proxy` (172.31.0.10), scanner containers |
| `appsec-lab-net` (172.30.0.0/24) | yes (no gateway) | `appsec-egress-proxy` (172.30.0.10), `appsec-scope-fixture` (172.30.0.20), `lab-juice-shop` (172.30.0.30), crAPI services |
| `appsec-edge-net` | no | loopback-only `socat` forwarders for UI access (`127.0.0.1:3000`, `127.0.0.1:8888`) |

- The proxy is the only container on both scan and lab networks. It publishes
  no host port.
- Scanner containers are run by the worker with `--network appsec-scan-net`.
- Direct traffic from a scanner container to a lab target, to the internet or
  to a lab-target hostname fails (no route / no DNS); traffic through the proxy
  to an allowlisted target works.
- `http://egress-proxy:8080` is the proxy address inside `appsec-scan-net`.

## Commands

```bash
# Start the default lab (proxy, fixture target, Juice Shop, UI forwarder).
scripts/lab_up.sh

# Optional: also start crAPI (heavy: several containers, ~2 GiB of limits).
scripts/lab_up.sh --with-crapi

# Stop the lab (add --volumes to remove crAPI data volumes).
scripts/lab_down.sh

# Trivy DB: read-only status; --apply downloads the bundle into data/trivy-cache.
scripts/fetch_trivy_db.sh
scripts/fetch_trivy_db.sh --apply
```

`scripts/lab_up.sh` creates `data/proxy-audit` with mode `0750`, exports the
host uid/gid as `APPSEC_LAB_UID`/`APPSEC_LAB_GID`, and starts
`appsec-egress-proxy` as that non-root user (default `10001:10001` when compose
is run without the script) so the bind-mounted audit directory is writable on
a fresh Linux checkout. The proxy healthcheck verifies it can append in
`/var/log/appsec`, not just that the port is open. The script then waits until
`appsec-egress-proxy` and `appsec-scope-fixture` report `healthy`; if they do
not, it exits non-zero and reports `NOT_ASSESSED` with a hint to read
`docker logs`.

## Scope-bypass lab tests

```bash
uv run pytest tests/lab -m lab -q
```

The tests start their own short-lived probe containers on `appsec-scan-net`
using `curlimages/curl` pinned by digest, and inspect network and container
state with `docker network inspect` / `docker inspect`. When Docker or a
required lab container is unavailable, every test is **skipped** with a reason
starting with `NOT_ASSESSED:` — a skip is never a pass.

What is asserted:

- direct scanner→target by hostname, by IP, and direct internet access all
  fail; DNS cannot resolve lab target names or `example.com` on `scan-net`;
- through the proxy: allowed path returns `200`, disallowed path/method return
  `403` and are audited; redirects to a non-allowlisted host, wrong port on an
  allowed host, metadata IP, localhost and IP-encoded hosts are blocked;
- the fixture target's per-target token bucket returns `429` and is audited;
- `appsec-scan-net` and `appsec-lab-net` are `internal`, the proxy is attached
  to both and publishes no host port, lab targets publish no ports, and the
  loopback UI forwarder binds `127.0.0.1` only;
- a container started with the same hardening flags as scanner containers
  reports `CapDrop=ALL`, `no-new-privileges`, read-only rootfs, pids/memory/CPU
  limits, non-root user, no Docker socket;
- the proxy JSONL audit log verifies as a hash chain.

## End-to-end with the real worker (PostgreSQL + API + scanners)

```bash
# 1. Start the lab and make sure the Trivy DB is present.
scripts/lab_up.sh
scripts/fetch_trivy_db.sh --apply

# 2. Start a throw-away PostgreSQL 17 (pinned digest) on loopback.
docker run -d --rm --name appsec-e2e-pg \
  -e POSTGRES_USER=appsec -e POSTGRES_PASSWORD=appsec -e POSTGRES_DB=appsec \
  -p 127.0.0.1:55432:5432 \
  postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325

# 3. Export the same settings for every command below.
export APPSEC_DATABASE_URL='postgresql+psycopg://appsec:appsec@127.0.0.1:55432/appsec'

# 4. Apply migrations and create a token (the token is printed once).
uv run alembic upgrade head
uv run python -m appsec_platform.cli create-token --name operator \
  --scopes jobs:read jobs:write reports:read

# 5. In two more terminals (with the same APPSEC_DATABASE_URL):
uv run python -m appsec_platform.api        # listens on 127.0.0.1:8000
uv run python -m appsec_platform.jobs.worker

# 6. Upload tests/fixtures/uploads/good.zip and create a job via curl; the worker
#    runs the digest-pinned Semgrep/Trivy containers on appsec-scan-net.
```

The worker runs scanner containers with `--user "$(id -u):$(id -g)"` and
refuses to start if its uid/gid is 0, so the Trivy cache files must be readable
by that uid (`scripts/fetch_trivy_db.sh` sets `a+rX`). Run output is written
under `data/runs/<run_id>/`: worker logs (`stdout.log`, `stderr.log`) and
`bola-config.json` stay in that directory, while the only path mounted
read-write into the scanner is `data/runs/<run_id>/out/`, where raw scanner
artefacts are kept and read with no-follow regular-file checks.

## Dynamic scanners (ZAP, Nuclei, BOLA)

Dynamic scanners are requested by target ID and need **no upload** (`upload_id`
is omitted). Their start URL is derived from the allowlist entry
(`scheme://host:port/`, or the first allowed path prefix when `/` is not
allowed, e.g. `http://test-target:8000/ok` for `lab-scope-fixture`).

| Scanner | Target | What it runs | Notes |
|---|---|---|---|
| `zap` | `lab-juice-shop` (or another allowlisted root URL) | `zap-baseline.py` spider + passive checks through the egress proxy | Baseline/passive only; the ZAP active profile is **not implemented** |
| `nuclei` | `lab-scope-fixture` (start URL `/ok`) | Reviewed templates listed in `rules/nuclei/allowlist.yaml` (`lab-fixture-ok` triggers on `/ok`) | Only listed files are mounted; `-ni`, `-duc`, `-nc`, `-dr`; rate limit 5/s |
| `bola` | `lab-crapi` only | Two-user cross-object `GET /identity/api/v2/vehicle/{object_id}/location` check | Needs crAPI running and `CRAPI_BOLA_*` variables exported in the **worker** process |

### BOLA lab credentials

crAPI's compose seeds two synthetic test users. Export their credentials in the
shell that starts `appsec_platform.jobs.worker` (the worker passes variable
**names** to `docker run -e NAME`; values are inherited in-container and never
appear in argv, config files or result JSON):

```bash
export CRAPI_BOLA_OWNER_EMAIL='test@example.com'
export CRAPI_BOLA_OWNER_PASSWORD='Test!123'
export CRAPI_BOLA_ATTACKER_EMAIL='adam007@example.com'
export CRAPI_BOLA_ATTACKER_PASSWORD='adam007!123'
```

These are crAPI's documented synthetic compose defaults for this isolated lab
only — never use real account credentials. Password values contain `!`, so
quote them in the shell. The endpoints and variable names are documented in
`config/bola_crapi.yaml` (confirmed from crAPI's OpenAPI spec and challenge
docs, then verified live).

### Create dynamic jobs

```bash
curl -sS -X POST http://127.0.0.1:8000/api/v1/jobs \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target_id":"lab-juice-shop","scanners":["zap"]}'

curl -sS -X POST http://127.0.0.1:8000/api/v1/jobs \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target_id":"lab-scope-fixture","scanners":["nuclei"]}'

curl -sS -X POST http://127.0.0.1:8000/api/v1/jobs \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target_id":"lab-crapi","scanners":["bola"]}'
```

What the outcomes mean:

- `completed` + `PASS`: the scanner finished with no findings/alerts (for BOLA:
  the attacker request was denied with 401/403/404 or returned a different
  object id).
- `completed` + `FAIL`: the scanner finished and recorded findings (`reason`
  gives the count; BOLA records one high-severity CWE-639 finding).
- `ERROR`: timeout, non-zero exit (other than expected findings), missing or
  invalid tool output, invalid allowlist/redaction config, or unexpected BOLA
  response/login/status. A failed scan is never treated as clean.
- `NOT_ASSESSED`: the check could not be performed — dead/unset proxy
  (`proxy_unavailable` for ZAP/Nuclei), BOLA credentials missing
  (`bola_user_config_missing`), BOLA run on a non-`lab-crapi` target
  (`bola_target_unsupported`), or a BOLA endpoint outside the allowlist
  (`bola_endpoint_not_allowed`). No `PASS` is ever recorded in these cases.

Real end-to-end coverage lives in `tests/integration/test_real_worker_lab.py`
(ZAP vs Juice Shop, Nuclei vs `lab-scope-fixture`, BOLA vs crAPI with and
without credentials, and full five-scanner jobs with HTML/PDF reports vs Juice
Shop and crAPI). Those tests skip with `NOT_ASSESSED:` when the lab or crAPI is
not running.

## Full lab run and reports (M4)

A full job uses all five scanners: `semgrep` + `trivy` over an uploaded archive
and `zap`, `nuclei`, `bola` against the target's allowlisted URL:

```bash
# Juice Shop: upload vulnerable_dependencies.zip, all five scanners.
curl -sS -X POST http://127.0.0.1:8000/api/v1/uploads \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@tests/fixtures/uploads/vulnerable_dependencies.zip"
# -> {"upload_id": "<UPLOAD_ID>", ...}

curl -sS -X POST http://127.0.0.1:8000/api/v1/jobs \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target_id":"lab-juice-shop","upload_id":"<UPLOAD_ID>",
       "scanners":["semgrep","trivy","zap","nuclei","bola"]}'

# crAPI: export the four CRAPI_BOLA_* variables in the worker process first
# (see "BOLA lab credentials"), upload good.zip and use target_id lab-crapi.
```

The worker runs the scanners; poll `GET /api/v1/jobs/<JOB_ID>` until
`status` is `completed`. The BOLA check on `lab-juice-shop` is recorded as
`NOT_ASSESSED` (`bola_target_unsupported`) and appears in the report's "Tests
that did not run" section.

Render and download reports (token needs `reports:read`):

```bash
curl -sS -D report.headers \
  -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8000/api/v1/jobs/$JOB_ID/report?format=html" -o report.html
curl -sS -D report-pdf.headers \
  -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8000/api/v1/jobs/$JOB_ID/report?format=pdf" -o report.pdf
```

Both responses carry `Content-Security-Policy: default-src 'none';
style-src 'unsafe-inline'; frame-ancestors 'none'`, `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and
`Cache-Control: no-store`; the PDF is served
as `application/pdf` with `Content-Disposition: attachment`. Reports are static
self-contained documents: inline CSS only, no remote assets/scripts, no PDF
links/JS/embedded files. Each successful or failed render is audited as
`report.requested`. The checked-in examples under `docs/samples/` were captured
from the real lab with:

```bash
APPSEC_SAMPLES_DIR=docs/samples \
  uv run pytest tests/integration/test_real_worker_lab.py -k real_full_lab -q
```

That test starts a throw-away Postgres container, creates an API app, uploads
the archive through `POST /api/v1/uploads`, creates the job through
`POST /api/v1/jobs`, runs the real worker, and downloads both formats through
the API endpoints with a `reports:read` token.

## Troubleshooting

| Symptom | Meaning / action |
|---|---|
| Worker check/run says `NOT_ASSESSED` with `trivy_db_missing` | Trivy cache is absent; run `scripts/fetch_trivy_db.sh --apply` |
| Scanner container exits with permission errors writing `/out` | Check `data/runs` ownership; containers write as the host uid, so the directory must be owned/writable by that uid (the worker creates it) |
| Lab tests skip with `NOT_ASSESSED: ...` | Docker or a required lab container is missing; start with `scripts/lab_up.sh`; a skip is not a pass |
| `appsec-egress-proxy` unhealthy | `docker logs appsec-egress-proxy`; the proxy fails closed if its audit log path is unwritable (allowed requests return `503 audit_unavailable`). Check `data/proxy-audit` ownership/mode against the proxy container uid (`docker exec appsec-egress-proxy id`) and restart with `scripts/lab_up.sh` |
| UI not reachable on `127.0.0.1:3000` | The `socat` forwarder is on `appsec-edge-net`; check `docker ps` for `appsec-ui-juice-shop` |
| Trivy DB refresh failed during `--apply` | The script leaves the existing cache in place and prints the last log lines; rerun or override `TRIVY_DB_REPOSITORY` |
| ZAP or Nuclei check is `NOT_ASSESSED` with `proxy_unavailable` | The egress proxy was unreachable from the scanner container or the proxy chain/URL is wrong; check `appsec-egress-proxy` is running on `appsec-scan-net` and `APPSEC_PROXY_URL` |
| BOLA check is `NOT_ASSESSED` with `bola_user_config_missing` | Export all four `CRAPI_BOLA_*` variables in the worker process (not just the API process) and restart the worker |
| BOLA run is `ERROR` with `bola_exit_code_1` / timeout | crAPI is not fully healthy or the proxy refused the request; check `docker ps` for the crAPI containers and `docker logs appsec-egress-proxy` |
| Nuclei check is `ERROR` with `nuclei_allowlist_invalid` | `rules/nuclei/allowlist.yaml` and the template files no longer match (sha256/id/protocol); only reviewed `http` templates listed there are allowed |
| Dynamic check is `ERROR` with `redaction_config_invalid` | `config/redaction.yaml` is missing or invalid; the scanner is not run unredacted |
| ZAP check is `ERROR` with `zap_exit_code_mismatch` | ZAP reported WARN/FAIL alerts (or missing output) with a contradictory exit code; inspect `data/runs/<run_id>/stdout.log` and `stderr.log` (scanner artefacts and any symlink-rejected output are under `data/runs/<run_id>/out/`) |
| crAPI web UI/API not reachable on `127.0.0.1:8888` | Start crAPI with `scripts/lab_up.sh --with-crapi`; check `docker ps` for `appsec-ui-crapi-web` and the crAPI containers |
| Report endpoint returns `403 insufficient_scope` | The token lacks `reports:read`; create/use a token with that scope |
| Report endpoint returns `422` | `format` must be `html` or `pdf` |
| Report endpoint returns `404 job_not_found` | The job id does not exist (no report audit event is written) |
| Report endpoint returns `500 report_render_failed` | The renderer raised; the response is audited as `report.requested` deny `render_failed` with job id/format. Check API logs for the exception |
| API fails to start with an invalid rule alias or OWASP map error | `policy/rule_aliases.yaml` or `policy/owasp_map.yaml` failed strict validation (version, framework/category, duplicate entries, alias self-reference); fix the policy file |
