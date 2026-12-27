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

`scripts/lab_up.sh` waits until `appsec-egress-proxy` and
`appsec-scope-fixture` report `healthy`; if they do not, it exits non-zero and
reports `NOT_ASSESSED` with a hint to read `docker logs`.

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

The worker runs scanner containers with `--user "$(id -u):$(id -g)"`, so the
Trivy cache files must be readable by that uid (`scripts/fetch_trivy_db.sh`
sets `a+rX`). Run output is written under `data/runs/<run_id>/` and raw
artefacts are kept there.

## Troubleshooting

| Symptom | Meaning / action |
|---|---|
| Worker check/run says `NOT_ASSESSED` with `trivy_db_missing` | Trivy cache is absent; run `scripts/fetch_trivy_db.sh --apply` |
| Scanner container exits with permission errors writing `/out` | Check `data/runs` ownership; containers write as the host uid, so the directory must be owned/writable by that uid (the worker creates it) |
| Lab tests skip with `NOT_ASSESSED: ...` | Docker or a required lab container is missing; start with `scripts/lab_up.sh`; a skip is not a pass |
| `appsec-egress-proxy` unhealthy | `docker logs appsec-egress-proxy`; the proxy fails closed if its audit log path is unwritable |
| UI not reachable on `127.0.0.1:3000` | The `socat` forwarder is on `appsec-edge-net`; check `docker ps` for `appsec-ui-juice-shop` |
| Trivy DB refresh failed during `--apply` | The script leaves the existing cache in place and prints the last log lines; rerun or override `TRIVY_DB_REPOSITORY` |
