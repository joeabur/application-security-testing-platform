# Plan — application-security-testing-platform

Status: **approved** (2026-12-26). M0–M4 complete; Review prompt completed 2026-12-29; review findings remediated 2026-12-29 (§15).
Last updated: 2026-12-29. Real check output recorded in README §4–§5.

## 1. Problem

Small security teams run Semgrep, a dependency scanner, OWASP ZAP and Nuclei as
separate tools with separate outputs. Each tool has its own scope rules, rate
behaviour, finding format and failure modes, and none of them share an audit
trail. Running them "safely" against an approved target means re-checking scope
in four places.

This project is an API-first service (FastAPI + PostgreSQL) that:

1. accepts scan jobs for **pre-approved targets only**;
2. runs each scanner in its own locked-down container behind a single
   allowlisting egress proxy that checks **every request** (including redirects
   and DNS resolution);
3. records a tamper-evident audit log of every scope decision;
4. normalises findings into one schema, deduplicates and maps them to OWASP
   categories; and
5. renders HTML and PDF reports that safely display untrusted target content
   and explicitly list the checks that did not run.

The only targets in the lab are two deliberately vulnerable local applications,
OWASP Juice Shop and OWASP crAPI, on isolated Docker networks.

## 2. Goals and non-goals (v1)

**Goals**

- Scope enforcement is the first thing built and is enforced at two layers:
  application-level `ScopeGuard` (for the BOLA checker and adapters) and
  network-level egress control (scanner containers have no route anywhere except
  the allowlisting proxy).
- Authenticated job API with per-token scopes, per-target rate limits and an
  append-only audit log.
- One `Finding` JSON schema; dedup; OWASP Top 10:2025 and OWASP API Security
  Top 10:2023 mapping.
- HTML and PDF reports with escaping tests and a "not run / errored" section.
- Full lab run against Juice Shop and crAPI with a saved sample report.

**Non-goals (v1)**

- Scanning the public internet or any host not in the lab allowlist.
- Multi-tenant accounts, SSO, a web UI, auto-remediation, ticketing.
- Authenticated crawling of arbitrary apps (only the crAPI two-user BOLA check).
- Production hardening beyond what the threat model covers; this is a lab
  platform.
- Kubernetes deployment.

## 3. Verified environment (2026-12-26)

Commands run in the project folder, real output:

| Check | Result |
|---|---|
| `python3 --version` | Python 3.15.2 (system Homebrew) |
| `python3.12 --version` | not found on PATH |
| `uv python list` | `cpython-3.12.16-macos-aarch64-none` already installed under `~/.local/share/uv/python/` |
| `uv --version` | uv 0.13.10 |
| `docker --version` / `docker compose version` | **not found** — no Docker, Podman, Colima or OrbStack installed |
| `git --version` | 2.54.0 (Apple Git-157) |
| `gh auth status` | authenticated as `joeabur` |
| hardware | macOS 27.2.1, arm64, 16 GiB RAM, 231 GiB free |
| git identity | `user.name` / `user.email` not set globally (commits will fail until configured) |

Consequences:

- Python 3.12 will be selected with `uv python pin 3.12` and `requires-python = ">=3.12,<3.13"`.
- **No container runtime means the lab and every dynamic scanner cannot run
  yet.** Everything from milestone M1 onward that needs containers must be
  reported `NOT_ASSESSED` until a runtime is installed. Installing one is a
  system change and needs Joseph's approval (see Risks).
- Unit tests that do not need Docker can run immediately.

## 4. Architecture

```mermaid
flowchart LR
    subgraph control["Control plane (FastAPI app host)"]
        api["FastAPI API<br/>auth, jobs, reports"]
        worker["Job worker<br/>argv-only container launcher"]
        pg[("PostgreSQL<br/>jobs, runs, findings, audit log")]
        api --> pg
        worker --> pg
    end

    subgraph scan_net["scan-net (internal: no gateway, no egress)"]
        scanners["Scanner containers<br/>Semgrep, Trivy, ZAP baseline,<br/>Nuclei, BOLA checker<br/>(no Docker socket, non-root, read-only rootfs)"]
    end

    proxy["Egress proxy / ScopeGuard<br/>canonicalise URL, resolve+pinned IP,<br/>allowlist, token-bucket rate limit, audit"]

    subgraph lab_net["lab-net (internal: no gateway, no egress)"]
        juice["OWASP Juice Shop :3000"]
        crapi["OWASP crAPI :8888<br/>web, identity, community, workshop,<br/>gateway, postgres, mongo, ..."]
    end

    worker -->|docker run with fixed flags,<br/>images pinned by digest| scanners
    scanners -->|"HTTP_PROXY / HTTPS_PROXY (only route out)"| proxy
    proxy -->|"host:port + path + method + resolved IP<br/>must match allowlist"| juice
    proxy -->|"host:port + path + method + resolved IP<br/>must match allowlist"| crapi
    api -. "port published on 127.0.0.1 only" .-> operator["Operator / test client"]
    operator -->|"API requests via loopback"| api
```

### Trust boundaries

| Boundary | Trusted side | Untrusted side |
|---|---|---|
| API edge | FastAPI app | CLI clients, uploaded source archives, job parameters |
| Scanner edge | Worker + Docker daemon | Scanner containers processing untrusted target responses / source code |
| Egress edge | Egress proxy | Scanner containers' outbound requests (every request re-validated) |
| Lab edge | Proxy | Deliberately vulnerable Juice Shop / crAPI responses (untrusted content in reports) |
| Report edge | Operator browser | Finding text/evidence derived from target content |

The worker's Docker socket access is the most privileged component; it is
documented in the threat model and never exposed to scanner containers.

## 5. Scope enforcement design

### 5.1 Allowlist model

Deny by default. The allowlist is versioned YAML (`config/allowlist.yaml`), not
editable through the job API. One entry:

| Field | Meaning |
|---|---|
| `id` | stable name, e.g. `lab-juice-shop`, `lab-crapi` |
| `scheme` | `http` only in v1 for path-level rules (see 5.5) |
| `host` | exact hostname, e.g. `juice-shop`; no wildcards, no IP literals in v1 |
| `port` | exact port |
| `allowed_path_prefixes` | path prefixes; default deny (`/` for whole lab app only if listed) |
| `allowed_methods` | explicit list, e.g. `[GET, HEAD]` or `[GET, POST]` |
| `rate_limit` | `{requests_per_second, burst}` enforced per target by the proxy |
| `lab_cidrs` | CIDRs the resolved IP(s) must fall in (the lab compose subnet) |

`host` resolves to a private IP; private IPs are **only** allowed if inside the
entry's `lab_cidrs`. Loopback, link-local (including `169.254.169.254`),
multicast, unspecified, broadcast and public addresses are always rejected,
even if they appear in a redirect.

### 5.2 URL canonicalisation (reject ambiguity, do not "clean up")

Before any lookup, a target URL is parsed and canonicalised; anything
non-canonical is rejected, not silently fixed:

- hostname lowercased, IDNA/ASCII only, one trailing dot stripped at most;
  reject control characters, backslashes, whitespace, `%`-encoded host or
  authority, unicode dot variants, empty labels;
- reject `userinfo@` in the authority;
- IP literals must round-trip to the same canonical text as the input; so
  decimal (`2130706433`), hex (`0x7f000001`), octal, short (`127.1`),
  IPv4-mapped IPv6 (`[::ffff:127.0.0.1]`) and zone IDs are all rejected;
- scheme must be in `{http, https}` and match the allowlist entry;
- port must match the entry (no default-port guessing);
- path is normalised (dot-segments resolved) and must start with an allowed
  prefix; method must be in the entry's list.

### 5.3 Per-request check and DNS pinning

The egress proxy is the only route out of `scan-net`:

1. Scanner sends a proxy request (absolute-form `http://…` or `CONNECT host:port`).
2. Proxy canonicalises and matches the request against the allowlist
   (`target`, `scheme`, `port`, `method`, `path_prefix`).
3. Proxy resolves the allowed hostname itself using a configured resolver
   (Docker embedded DNS on `lab-net`); **all** returned A/AAAA addresses must be
   inside the entry's `lab_cidrs`. Any failure → `403 blocked` + audit event.
4. Proxy connects to the already-resolved IP (DNS is pinned for that
   connection; it is never re-resolved during the request) and sends the
   original `Host` header / TLS SNI.
5. Redirects are not followed by the proxy. If a scanner follows a redirect,
   the next request arrives at the proxy and goes through step 2 again; a
   redirect to a non-allowlisted host, port or IP is blocked and audited.
6. A token bucket per target (`rate_limit`) returns `429` when exhausted;
   `Retry-After` is set. The same limit is passed to scanners that support
   their own cap (e.g. Nuclei `-rate-limit`).

The application-level `ScopeGuard` runs the same canonicalisation and
allowlist check before the BOLA checker or any adapter issues a request
(defence in depth and a clean `FAIL`/`NOT_ASSESSED` result instead of a raw 403).

### 5.4 Network-level egress limits

Docker Compose networks are declared `internal: true`, which removes the
default gateway and external connectivity:

- `scan-net`: scanner containers only, plus the proxy's internal-facing
  interface. Scanners are started with `--network scan-net`, `HTTP_PROXY` /
  `HTTPS_PROXY` / `NO_PROXY=` pointing at the proxy, no published ports, no
  Docker socket, `--cap-drop ALL`, `--security-opt no-new-privileges`,
  read-only root filesystem with a tmpfs output dir, and memory/CPU/pids
  limits.
- `lab-net`: lab targets, plus the proxy's lab-facing interface. Published UI
  ports bind to `127.0.0.1` only.
- The proxy is the only container attached to both networks. It exposes one
  port on `scan-net` and nothing admin-related.
- There is no route between `scan-net` and `lab-net` except through the proxy.
  Raw TCP/UDP, ICMP, DNS exfiltration and custom resolvers from a scanner have
  nowhere to go. This is proven by lab tests that try each one and expect
  failure.

### 5.5 Known limitation: HTTPS

An HTTP `CONNECT` tunnel only exposes `host:port`, not path or method, so for
HTTPS the proxy can enforce scheme/host/port and the resolved IP but not path
prefixes or methods (without TLS interception, which is not planned). v1 lab
targets are plain HTTP inside `lab-net`. If an HTTPS target is allowlisted, the
entry must be host-level only and the report notes the coarser enforcement.

### 5.6 Bypass tests (all must be blocked and audited)

Each case has a failing fixture (the bypass attempt) and is a test:

- redirect `302` from allowed target to a non-allowlisted host;
- redirect to a non-allowlisted port on an allowed host; redirect to
  `169.254.169.254`, `127.0.0.1`, `localhost`, `[::1]`, `0.0.0.0`;
- DNS changes between check and connect (mock resolver: first answer inside
  `lab_cidrs`, second answer outside) → pinned resolution must not re-resolve;
- DNS answer containing both an allowed and a disallowed IP → reject all;
- IP encodings: decimal, hex, octal, short, IPv4-mapped IPv6, zone ID,
  userinfo (`http://allowed@evil/`), backslash, `%2f`/`%40` in authority,
  trailing dot, unicode dot;
- disallowed method (`DELETE`, `PUT`) and path outside the prefixes, including
  dot-segment traversal;
- `CONNECT` to a non-allowlisted host;
- scanner container direct `curl http://juice-shop:3000/` fails (no route),
  direct public egress fails, DNS lookup of `example.com` yields no usable
  route;
- rate-limit breach returns `429` and is audited.

## 6. Data model

Core entities (PostgreSQL, SQLAlchemy 2.0 + Alembic):

| Table | Key fields |
|---|---|
| `api_tokens` | id, name, token_hash (Argon2id), scopes, created_at, revoked_at, last_used_at |
| `uploads` | id, sha256, size_bytes, original_name (escaped on display), stored_path, created_at |
| `jobs` | id (UUIDv7), target_id, scanners[], upload_id, status, requested_by_token, idempotency_key, created_at, started_at, finished_at, cancelled_at |
| `scan_runs` | id, job_id, scanner, profile, status, exit_code, reason, tool_version, image_ref, started_at, finished_at |
| `check_results` | id, job_id, check_key, status (PASS/FAIL/ERROR/NOT_ASSESSED), reason, run_id |
| `findings` | id, job_id, scan_run_id, fingerprint, schema fields below |
| `audit_events` | seq, timestamp, actor (token id / job id / proxy), event_type, target_id, decision, reason, request_hash, prev_hash, entry_hash |

`audit_events` is append-only: a DB trigger rejects `UPDATE`/`DELETE`, and each
row's `entry_hash = sha256(prev_hash || canonical_json(entry))` so tampering is
detectable. Proxy allow/deny decisions and job/auth/report events all go here.

### 6.1 State machines

- Job: `queued → running → completed | failed | cancelled`.
- Scan run: `pending → running → completed | error | not_assessed`.
- Check result: `PASS | FAIL | ERROR | NOT_ASSESSED`.

Rules:
- `PASS` only when the check actually ran and evaluated cleanly.
- Crash, timeout, non-zero tool exit, unparseable output, network failure →
  `ERROR`.
- Skipped because of missing config/credentials, disabled profile, or missing
  prerequisite (e.g. no Docker, no test users) → `NOT_ASSESSED`.
- Reports list every `ERROR` and `NOT_ASSESSED` check in "Tests that did not
  run" with its reason.

### 6.2 Findings JSON schema (v1 draft)

Saved as `docs/schemas/finding.schema.json` in M0; the table is the field list:

| Field | Type | Notes |
|---|---|---|
| `schema_version` | string | `"1.0"` |
| `id` | UUIDv7 | platform identifier |
| `fingerprint` | string (64 hex) | dedup key, see §8 |
| `title` | string | plain text from mapping table (not raw target text) |
| `description` | string | plain text; escaped at render time |
| `severity` | `info\|low\|medium\|high\|critical\|unknown` | tool severity normalised |
| `confidence` | `low\|medium\|high\|unknown` | optional, from tool or mapping |
| `cwe` | list of ints | e.g. `[639]` |
| `owasp` | list of `{framework, id, name}` | `owasp-top10-2025` / `owasp-api-top10-2023` |
| `cvss` | object or null | `{version, vector, base_score}` when the tool supplies it |
| `target` | object | `{target_id, scheme, host, port}` |
| `location` | object | kind `file\|url\|dependency\|endpoint`: `file_path`, `line`, `column`, `url`, `method`, `parameter`, or `package {ecosystem, name, version, fixed_version}` |
| `evidence` | object | `{request_redacted?, response_redacted?, notes?}` — always after redaction, size-capped |
| `remediation` | string | from mapping table, optional |
| `references` | list of http(s) URLs | validated scheme |
| `sources` | list of `{tool, tool_version, rule_id, scan_run_id, finding_id}` | all merged sources after dedup |
| `created_at` | RFC 3339 UTC | |

Tool output is kept as immutable artefacts per run (mounted output dir) and can
be re-parsed; the `findings` table stores only normalised, redacted data.

## 7. API and worker

### 7.1 Endpoints (v1)

| Method + path | Auth scope | Purpose |
|---|---|---|
| `POST /api/v1/uploads` | `jobs:write` | upload source archive (zip only, size limit, no symlinks, safe extraction) |
| `POST /api/v1/jobs` | `jobs:write` | create job `{target_id, scanners?, upload_id?, idempotency_key?}` |
| `GET /api/v1/jobs/{job_id}` | `jobs:read` | status, per-scanner runs, check results |
| `GET /api/v1/jobs/{job_id}/findings` | `jobs:read` | deduplicated findings |
| `POST /api/v1/jobs/{job_id}/cancel` | `jobs:write` | cancel queued/running job |
| `GET /api/v1/jobs/{job_id}/report?format=html\|pdf` | `reports:read` | rendered report |
| `GET /healthz`, `GET /readyz` | none | liveness/readiness |

- Auth: `Authorization: Bearer <token>`; tokens are random 256-bit values
  shown once at creation and stored only as Argon2id hashes. No default token,
  no self-registration. Bootstrap via CLI: `python -m appsec_platform.cli create-token --name ... --scopes ...`.
- API-level rate limits per token and per target; 429 with `Retry-After`.
- Request bodies validated with strict Pydantic v2 models; unknown fields
  rejected; errors never echo raw tokens.
- Audit every auth success/failure, job transition, upload, report download,
  and every proxy decision.

### 7.2 Worker

- Separate process polling PostgreSQL with `SELECT … FOR UPDATE SKIP LOCKED`
  (no extra broker dependency for v1).
- Launches scanners with `asyncio.create_subprocess_exec` / `subprocess` argv
  lists. No `shell=True`, no `os.system`, no string-built commands, no user
  input reaches a shell. Scanner arguments come from validated enums, parsed
  URLs/IDs and fixed flags.
- Container launch flags are fixed in code (digest-pinned image, `--network
  scan-net`, env with proxy only, read-only mounts, resource limits, timeout,
  `--rm`), see §5.4.
- Unexpected scanner output → `ERROR` check/run; never treated as clean.

## 8. Scanners, dedup and mapping

### 8.1 Scanner adapters

All images pinned by digest in `config/scanners.yaml`; startup verifies the
digest recorded in each `scan_run`. Tools run offline against bundled
rules/templates/databases; only target traffic goes through the proxy.

| Adapter | Pinned tool | Invocation shape (verified against the pinned images) | Profile |
|---|---|---|---|
| Semgrep | `semgrep/semgrep` image (official, Docker Hub verified publisher) | `semgrep scan --config <vendored rules dir> --json --output /out/semgrep.json <src>` | static source scan of uploaded archive; rulesets vendored at image build so no registry call at job time |
| Dependency scan | Trivy (pinned image) over uploaded lockfiles/manifests (`trivy fs … --format json`) | vulnerability DB refreshed by a separate scheduled fetch step into a volume; job-time scan uses the cached DB (Trivy documents offline/air-gapped DB use) | static; covers Python, Node, etc. lockfiles present in the archive |
| OWASP ZAP | `ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1…` (2.17.1) | `zap-baseline.py -t <url> -J zap.json -m 1 -T 3 -z "-dir /tmp/zap-home -silent -config connection.proxyChain.enabled=true -config connection.proxyChain.hostName=<proxy host> -config connection.proxyChain.port=<proxy port>"` with the output dir mounted at `/zap/wrk:rw` (baseline = spider + passive scanning, no attacks) | `baseline-passive` only. The optional active profile is **not implemented** (decided 2026-12-27; no active-scan flags are ever passed) |
| Nuclei | `projectdiscovery/nuclei@sha256:582d5546…` (3.11.1) | `nuclei -u <url> -jsonl -o /out/nuclei.jsonl -ni -duc -nc -dr -proxy <proxy> -rate-limit 5 -c 5 -timeout 10 -retries 1 -t /templates/<id>.yaml …`; each allowlisted template is bind-mounted read-only | `bundled-allowlist`: reviewed templates live in `rules/nuclei/` and are pinned by sha256 in `rules/nuclei/allowlist.yaml` (id/file/sha256/reviewed/reason). The image ships no templates; registry fetches/auto-updates disabled; `-ni` disables Interactsh callbacks |
| BOLA/IDOR (crAPI) | Python 3.12 stdlib checker (`src/appsec_platform/scanners/bola_crapi.py`) run in `python:3.12-slim@sha256:df5f432e…` | signs in as owner and attacker users via `POST /identity/api/auth/login`, lists the owner's vehicles via `GET /identity/api/v2/vehicle/vehicles`, then requests `GET /identity/api/v2/vehicle/{object_id}/location` with the attacker token through the egress proxy (`HTTP_PROXY`) | `crapi-bola`: target `lab-crapi` only; two users from env-var names in `config/bola_crapi.yaml` (values passed with `docker run -e NAME`, never argv); endpoints confirmed from crAPI's OpenAPI spec and challenge docs; ids masked, evidence redacted |

Scanner-specific handling:
- Semgrep: docs say `semgrep scan` exits `0` on findings unless `--error` is
  passed; `--error` gives `1` on findings. Treat `0` as clean-completed,
  `1` as completed-with-findings, anything else (2, 3, 4, 5, 7, 8, 13, 143,
  timeout, unparseable JSON) as `ERROR`.
- ZAP baseline exits `0` ok, `1` FAIL, `2` WARN, `3` other failure — only
  the JSON report is parsed. Findings with exit `1`/`2` → `FAIL`; findings with
  exit `0` are accepted only when every finding is `info` (ZAP records
  informational alerts with rc 0) — any WARN/FAIL alert with exit `0` is
  `ERROR` (`zap_exit_code_mismatch`). No alerts with exit `1`/`2` is `ERROR`.
  Exit `3` with no report and proxy-failure markers in stdout → `NOT_ASSESSED`
  (`proxy_unavailable`); other exit `3`, missing/invalid report or timeout →
  `ERROR`. Verified against pinned ZAP 2.17.1: Juice Shop → exit 2, 3 alert
  rules × 5 instances = 15 findings; clean `/ok` endpoint → exit 0, no alerts;
  dead proxy/wrong proxy hostname → exit 3, no report, `NOT_ASSESSED`.
- ZAP is configured to use the egress proxy chain; if proxy wiring cannot be
  applied (invalid proxy URL), the run is `ERROR` (never "run it directly").
- crAPI's upstream compose uses `:latest` tags; we copy the compose file into
  the repo and pin every service image by digest. The crAPI chatbot/chromadb
  services and any LLM API keys are left disabled/empty (no outbound calls).
  Lab credentials are local fake values generated for this lab or taken from
  crAPI's documented compose defaults; no real secrets.
- Nuclei: exit 0 with findings → completed `FAIL`; exit 0 with empty output →
  `PASS`; non-zero exit with `all proxies are dead` in stdout → `NOT_ASSESSED`
  (`proxy_unavailable`); other non-zero exit, missing/malformed JSONL or
  timeout → `ERROR`. Templates are resolved host-side before launch: the
  allowlist must validate, every listed file must stay inside
  `rules/nuclei/`, match its sha256, declare only `http` protocols, contain no
  `{{interactsh` reference; only listed files are mounted. Any allowlist
  failure → `ERROR` (`nuclei_allowlist_invalid`) without running the container.
- BOLA checker outcomes: attacker request denied with a configured status
  (401/403/404) or receiving a different object id → `PASS`; HTTP 200 with the
  owner's object id echoed → `FAIL` (high severity/confidence, CWE-639,
  `bola:<rule_id>` fingerprint); missing user env vars or proxy not configured
  → `NOT_ASSESSED`; timeout, login failure, unreadable/invalid response,
  unexpected status or malformed checker output → `ERROR`. Worker preflight
  rejects non-`lab-crapi` targets and out-of-scope endpoints as `NOT_ASSESSED`
  before launching the container. The checker's result JSON carries only
  outcome/status/masked ids/field names; evidence is built host-side with
  masked ids and the redactor.

### 8.2 Evidence redaction

- Redact before storage: `Authorization`, `Cookie`, `Set-Cookie`, API keys,
  passwords, tokens, emails and PII in bodies; object identifiers in BOLA
  evidence are masked consistently (e.g. first 8 chars + `…`) so the
  differential is still provable without leaking the full value.
- Redaction rules in `config/redaction.yaml`; unit tests with seeded canary
  tokens assert they never appear in stored findings or reports.
- Evidence size caps (bytes) and truncation markers: `max_evidence_bytes: 4096`
  per evidence field, marker `…[truncated]`; evidence keys are limited to
  `request_redacted`, `response_redacted`, `notes`. ZAP/Nuclei/BOLA parsers
  redact all tool/target-derived strings before `build_finding`; invalid or
  missing redaction config → `ERROR` (`redaction_config_invalid`) without
  running the scanner. BOLA object ids are masked host-side to first 8 chars +
  `…`.

### 8.3 Deduplication

- `fingerprint = sha256(canonical_json({rule_key, target_id, location_key, parameter}))`
  where `rule_key` is a curated unified key (aliases in
  `policy/rule_aliases.yaml` map tool rule IDs, e.g. `zap:10021`,
  `semgrep:<rule-id>`, `nuclei:<template-id>`, `bola:crapi-object-read`, to
  one key), and `location_key` normalises URL/host/port/path/file/line.
- Merge keeps the highest severity, the union of `sources`, CWEs, references
  and evidence (redacted), deterministic primary source by priority.
- Unknown tools/rules keep `rule_key = <tool>:<rule_id>` and are not merged
  across tools unless an alias exists. Unmapped rules are reported as
  "unmapped", never guessed.

### 8.4 OWASP mapping

- Web/static/DAST findings → **OWASP Top 10:2025** (current release, verified at
  owasp.org/Top10/2025): A01 Broken Access Control, A02 Security
  Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic
  Failures, A05 Injection, A06 Insecure Design, A07 Authentication Failures,
  A08 Software or Data Integrity Failures, A09 Security Logging and Alerting
  Failures, A10 Mishandling of Exceptional Conditions.
- API findings (BOLA checker and API-tagged rules) → **OWASP API Security Top
  10:2023**, e.g. BOLA → API1:2023 Broken Object Level Authorization.
- Mapping table `policy/owasp_map.yaml` keyed by `rule_key` first, CWE second;
  entries reviewed against the official lists; no mapping entry → listed as
  unmapped.

## 9. Reports

- HTML via Jinja2 with `autoescape=True` and `select_autoescape`; **no**
  `|safe` on any tool- or target-derived value. Titles/descriptions come from
  our mapping table; evidence, URLs and names from the target are escaped as
  text.
- `href`/`src` values are only emitted for validated `http`/`https` URLs from
  the references allowlist; everything else is shown as text.
- CSP meta tag (`default-src 'none'; style-src 'unsafe-inline'`), no remote
  scripts/fonts/images.
- PDF generated from the same sanitised HTML with WeasyPrint (no network
  fetches; if WeasyPrint's native libraries cannot be installed without a
  system package, that is raised for approval and a pure-Python fallback is
  proposed). **As built (M4, 2026-12-28):** WeasyPrint's native pango/cairo
  libraries were not present and no system package was installed; the
  pure-Python ReportLab fallback renders the PDF from the same sanitised
  report model/context as the HTML (not a browser engine), with text escaping
  and no links, annotations, JavaScript, embedded files or network access.
  This is documented in README §7 and docs/THREAT_MODEL.md.
- Escaping tests use hostile fixtures: `<script>`, event-handler attributes
  (`" onerror=`), `javascript:` URLs, `<iframe>`, `<svg onload>`, CSS
  `url(http://…)`, template injection strings (`{{7*7}}`), with a canary server
  asserting the PDF/HTML renderer made zero outbound requests.
- Report sections: summary/counts by severity and OWASP category, deduplicated
  findings with sources/evidence, **Tests that did not run** (every `ERROR` /
  `NOT_ASSESSED` check with reason and timestamp), scope decisions summary
  from the audit log, tool versions and pinned digests, limitations.
- Sample report from the real lab run saved under `docs/samples/` in step D.

## 10. Folder layout

```text
application-security-testing-platform/
├── AGENTS.md
├── README.md                       # problem, Mermaid diagram, quick start, sample output, limitations
├── LICENSE                         # chosen with Joseph in M0
├── SECURITY.md
├── Dockerfile                      # control plane image (pinned base by digest)
├── docker-compose.yml              # app + postgres + lab + scanner networks
├── lab/
│   ├── docker-compose.lab.yml      # Juice Shop + crAPI, pinned digests, internal networks
│   └── images.lock                 # resolved image digests
├── config/
│   ├── allowlist.yaml
│   ├── scanners.yaml               # image@sha256, tool versions, profiles
│   ├── redaction.yaml
│   └── bola_crapi.yaml            # env-var names only, no secrets
├── policy/
│   ├── rule_aliases.yaml
│   └── owasp_map.yaml
├── docs/
│   ├── PLAN.md
│   ├── THREAT_MODEL.md
│   ├── schemas/finding.schema.json
│   ├── schemas/audit_event.schema.json
│   ├── runbooks/lab.md
│   └── samples/                    # real sample report (step D)
├── src/appsec_platform/
│   ├── api/                        # routers, auth deps, error handlers
│   ├── core/                       # settings, logging, security utilities
│   ├── db/                         # models, session, migrations access
│   ├── scope/                      # canonicalisation, allowlist, ScopeGuard
│   ├── proxy/                      # egress proxy, resolver, token bucket, audit writer
│   ├── jobs/                       # queue, state machine, worker
│   ├── scanners/                   # base + semgrep, trivy, zap, nuclei, bola_crapi
│   ├── findings/                   # schema, normalise, redact, dedup, owasp mapping
│   ├── reports/                    # html renderer, pdf renderer, templates/
│   └── cli.py
├── migrations/                     # Alembic
├── tests/
│   ├── unit/
│   ├── integration/                # needs postgres
│   ├── lab/                        # needs Docker; marked; skipped => NOT_ASSESSED in reports
│   └── fixtures/                   # failing + passing fixture per check; hostile report content
├── scripts/                        # lab_up.sh, lab_down.sh, fetch_trivy_db.sh
├── pyproject.toml
├── uv.lock
└── .github/workflows/ci.yml        # actions pinned to commit SHAs
```

## 11. Milestones and checklist

Each task ends with: run tests, report files changed / commands / real output /
unfinished, then Joseph commits. Do not start the next task until then.

### M0 — Foundations (part of first build task)
- [x] `uv python pin 3.12`, `pyproject.toml` (`requires-python` 3.12), pinned deps + `uv.lock`
- [x] FastAPI skeleton with `/healthz`, settings via env, structured logging
- [x] Ruff, mypy (strict), pytest configured; dev commands documented
- [x] `LICENSE` choice confirmed with Joseph (MIT vs Apache-2.0); `SECURITY.md`; `.gitignore` (ignores `.env`, artefacts)
- [x] `docs/THREAT_MODEL.md` (assets, actors, trust boundaries, STRIDE/abuse cases from §4–5, out-of-scope)
- [x] `docs/schemas/finding.schema.json` + validation tests using failing/passing fixtures
- [x] `docs/schemas/audit_event.schema.json` + validation tests using failing/passing fixtures
- [x] `Dockerfile` (pinned base digest), CI workflow with Actions pinned to SHAs
- [x] README skeleton → expanded README (problem, Mermaid diagram, quick start, real sample output, limitations — claims only for what exists)

### M1 — Scope enforcement and lab isolation (Prompt B, part 1)
- [x] Allowlist loader + strict URL canonicaliser
- [x] `ScopeGuard` check pipeline (scheme/host/port/path/method, CIDR check)
- [x] Unit tests: canonical/allow fixture passes; every bypass fixture from §5.6 is rejected
- [x] Egress proxy with pinned DNS resolution, token-bucket rate limiting, 429s, audit writer
- [x] Proxy tests with injectable resolver: allowed request forwarded; redirect target blocked; DNS rebind blocked; mixed A/AAAA blocked; IP encodings blocked; rate limit 429; audit rows written
- [x] `lab/docker-compose.lab.yml`: Juice Shop + crAPI pinned by digest, `lab-net` internal, UI ports on `127.0.0.1` only, chatbot/LLM disabled
- [x] Compose scanner/control network (`scan-net` internal, proxy dual-homed)
- [x] Lab bypass proof tests: direct scanner→target and scanner→internet attempts fail; via proxy allowed; container hardening flags asserted; all report `NOT_ASSESSED` (not pass) when Docker/stack absent, pass when run
- [x] Audit log append-only trigger + hash-chain verification test (fixtures: tampered row detected)
- [x] `scripts/lab_up.sh`, `scripts/lab_down.sh`, `scripts/fetch_trivy_db.sh`; `docs/runbooks/lab.md`
- [x] `tests/lab` real-worker e2e against pinned Semgrep/Trivy containers (Needs lab stack + Trivy DB)

### M2 — Authenticated job API + Semgrep + dependency scanning (Prompt B, part 2)
- [x] DB models + Alembic migration for all §6 tables (append-only `audit_events` trigger + hash chain)
- [x] Token creation CLI, Argon2id hashing, scopes, auth failure audits, API rate limits
- [x] Upload validation (zip only, size cap, no path traversal/symlinks — with failing and passing fixtures)
- [x] Jobs API, state machine, cancel, idempotency key
- [x] Worker with `FOR UPDATE SKIP LOCKED`, argv-only subprocess runner (test proving shell metacharacters in values are never interpreted), container hardening flags, timeouts
- [x] Semgrep adapter: vulnerable fixture → finding; clean fixture → no finding; crash/invalid output → `ERROR`; exit-code mapping tests; pinned image digest
- [x] Trivy adapter: vulnerable-lockfile fixture → finding; clean fixture → none; DB-missing → `NOT_ASSESSED`/`ERROR` as defined; offline DB fetch script
- [x] Integration tests against Postgres (digest-pinned container, per-test fresh DB + `alembic upgrade head`)
- [x] Real-worker e2e against pinned Semgrep/Trivy containers: sample output captured (README §5); `tests/integration/test_real_worker_lab.py`
- [x] Progress report with commands, real output, what remains `NOT_ASSESSED`

### M3 — Dynamic testing and BOLA (Prompt C)
- [x] ZAP baseline adapter (passive only) via proxy; parse JSON → findings; timeout/exit 3 → `ERROR`; proxy-unavailable → `NOT_ASSESSED`
- [x] ZAP active profile decision: **not implemented** (strictly passive/baseline only); documented in §8.1, README and `docs/runbooks/lab.md` (not silently omitted)
- [x] Nuclei adapter with bundled pinned templates, allowlist builder, `-ni`, rate limit, proxy; fixtures: one harmless custom template that triggers on a lab fixture endpoint → finding; clean endpoint → none; crash → `ERROR`
- [x] Confirm crAPI BOLA endpoints from the lab's OpenAPI spec/docs (do not invent), document them in `config/bola_crapi.yaml` comments
- [x] BOLA checker using two config users: `PASS` fixture (403/404), `FAIL` fixture (200 with other user's object), `ERROR` fixture (timeout/bad JSON), `NOT_ASSESSED` fixture (missing user config) + tests
- [x] Redaction tests with canary tokens; evidence capped and redacted
- [x] Lab run against Juice Shop + crAPI: real outputs recorded

### M4 — Dedup, OWASP mapping, reports, lab evidence (Prompt D)
- [x] Fingerprint + merge rules with fixtures: same rule from two tools → one finding with two sources; different target/param → distinct; deterministic primary
- [x] `policy/owasp_map.yaml` + tests: mapped fixtures for OWASP Top 10:2025 and API Top 10:2023; unmapped fixture stays unmapped
- [x] HTML report renderer: hostile-content escaping tests (all zero hits on canary server; no script/iframe/svg/event attrs in output)
- [x] PDF renderer from sanitised HTML with no network fetch (canary test); fallback raised to Joseph if native libs needed (ReportLab pure-Python fallback used; native WeasyPrint libs not installed)
- [x] "Tests that did not run" section rendering every `ERROR`/`NOT_ASSESSED` with reasons + test
- [x] Full lab run through the API (Semgrep + dependency + ZAP baseline + Nuclei + BOLA) against Juice Shop and crAPI; sample HTML + PDF report in `docs/samples/`
- [x] README updated with real sample output, what was tested with mocks vs real lab, limitations
- [x] Final self-review against AGENTS.md (no skipped tests, no unverified claims)

## 12. Risks and mitigations

| # | Risk | Impact | Likelihood | Mitigation |
|---|---|---|---|---|
| 1 | **Docker/container runtime is not installed** on this machine; no Podman/Colima/OrbStack either | Lab, network isolation tests, ZAP/Nuclei and sample report cannot run until resolved | Certain (blocked now) | Ask Joseph to approve installing Docker Desktop/Colima/OrbStack; until then mark container-dependent work `NOT_ASSESSED` and keep building unit-testable parts |
| 2 | Worker needs Docker socket = host-root equivalent; scanner escape or worker compromise | Host compromise | Medium | Scanner containers never get the socket; fixed `docker` args; `--cap-drop ALL`, no-new-privileges, non-root, read-only rootfs, resource limits; document in threat model; never expose worker port publicly |
| 3 | Egress proxy bypass (scanner ignores proxy, raw TCP/UDP/ICMP, DNS, alternate protocol) | Unauthorized traffic leaves the lab | Medium | `internal: true` networks remove any route; scanners only on `scan-net`; tests attempt direct access; audit every decision; verify with `docker run` probe in lab tests |
| 4 | Proxy construction bugs (request smuggling, absolute-form parsing, header abuse) | Scope bypass | Medium | Small purpose-built proxy in Python; strict canonicalisation per §5.2; deny by default; extensive bypass fixtures; no reuse of untrusted inputs in headers |
| 5 | DNS rebinding / TOCTOU between check and connect | Scope bypass | Medium | Proxy resolves, validates all addresses against `lab_cidrs`, connects to pinned IP, never re-resolves; injectable resolver tests; scanners never resolve target names themselves (they only talk to the proxy) |
| 6 | HTTPS `CONNECT` hides path/method | Over-broad scope for HTTPS targets | Low in v1 (lab is HTTP) | Documented in §5.5; v1 allowlist restricts to HTTP lab targets; HTTPS entries host-level only |
| 7 | ZAP active scans / Nuclei templates destructive or cause external callbacks | Lab damage, outbound traffic | Medium | ZAP baseline/passive only (active profile not implemented); nuclei `-ni`, reviewed hash-pinned template allowlist mounted read-only, no registry fetch; all traffic through the allowlisting proxy |
| 8 | Report stored XSS / PDF SSRF from target-controlled content | Operator browser compromise / internal request from renderer | Medium | Autoescape only, no `\|safe`, URL scheme allowlist, CSP, no remote resources, hostile fixtures + canary server asserting zero fetches |
| 9 | Upstream crAPI/Juice Shop images use mutable `latest` tags; crAPI compose pulls in chatbot/chromadb/LLM env | Unreproducible lab, unexpected outbound calls | Medium | Copy compose into `lab/` and pin every image by digest in `images.lock`; disable chatbot/LLM services; no API keys set; record resolved digests in reports |
| 10 | crAPI is heavy (web, identity, community, workshop, gateway, postgres, mongo, chromadb, mailhog) on a 16 GiB host with a Docker VM | OOM / slow lab | Medium | Disable chatbot/chromadb; apply compose memory limits; document minimum resources; test lab start before writing scanner integration tests |
| 11 | PDF generation (WeasyPrint) needs native libs (pango/cairo via Homebrew) = system package | Blocked PDF step | Medium | Confirm in M0 with Joseph before `brew install`; if not approved, use pure-Python PDF fallback (reportlab) with the same escaping guarantees |
| 12 | Tool CLI/output drift across versions | Parser breaks / wrong findings | Medium | Pin tool versions and image digests; build parsers from real pinned-tool output fixtures; parse failure = `ERROR`, never empty-clean |
| 13 | Secrets leak into evidence, reports or git (API tokens, crAPI users, Authorization headers) | Credential exposure in public portfolio | Medium | Tokens hashed at rest; redaction before storage; canary-token tests; `.env` ignored; synthetic lab credentials only; no real account IDs or employer data |
| 14 | Supply chain: container images, Actions, Python deps | Compromise of build/scanner | Medium | Images by digest; Actions by commit SHA; `uv.lock`; dependabot/manual update only after tests |
| 15 | Git identity is not configured globally | Commits fail | Certain | Ask Joseph for repo-local `user.name`/`user.email` or let Joseph commit |
| 16 | Scope creep beyond lab (real targets) | Legal/ethical | Low | No public targets accepted; deny-by-default allowlist; `lab_cidrs` pin; README safety statement |

## 13. Open questions for review

1. Container runtime preference: Docker Desktop, Colima, or OrbStack (needed from M1 onward)?
2. LICENSE: MIT or Apache-2.0?
3. Repo-local git identity to use for commits, or will you commit each step yourself?
4. Is a host-level-only HTTPS scope acceptable for v1 (with path/method rules only for plain-HTTP lab targets)?
5. For ZAP: keep strictly passive/baseline only, or also add a reviewed active-rule allowlist on lab targets?
   — **Resolved 2026-12-27 (M3): strictly passive/baseline only.** The active profile is documented as not implemented.

## 14. References checked (2026-12-26)

- ZAP baseline scan (spider + passive, no attacks; exit codes; JSON report flag) — https://www.zaproxy.org/docs/docker/baseline-scan/
- Nuclei running docs (flags: `-jsonl`, `-rate-limit`, `-proxy`, `-ni`/`-interactsh`, `-duc`, template filters/exclusions) — https://docs.projectdiscovery.io/tools/nuclei/running
- Semgrep CLI / exit codes (`semgrep scan` exits 0 on findings unless `--error`; Docker image `semgrep/semgrep`) — https://semgrep.dev/docs/getting-started/cli and https://hub.docker.com/r/semgrep/semgrep
- Trivy vulnerability scanner docs (database caching/offline/air-gap) — https://trivy.dev/latest/docs/scanner/vulnerability/
- OWASP crAPI README and `deploy/docker/docker-compose.yml` (services, ports, `:latest` tags) — https://github.com/OWASP/crAPI
- crAPI challenge list and OpenAPI spec (BOLA endpoints confirmed in M3 from `docs/challengeSolutions.md` Challenge 1 and `openapi-spec/crapi-openapi-spec.json`, then verified live against `crapi-web`: `POST /identity/api/auth/login`, `GET /identity/api/v2/vehicle/vehicles`, `GET /identity/api/v2/vehicle/{vehicleId}/location`) — https://github.com/OWASP/crAPI/blob/develop/docs/challenges.md and https://github.com/OWASP/crAPI/blob/develop/openapi-spec/crapi-openapi-spec.json
- OWASP Juice Shop Docker image (`bkimminich/juice-shop`, port 3000) — https://hub.docker.com/r/bkimminich/juice-shop
- OWASP Top 10:2025 (current release) — https://owasp.org/Top10/2025/
- OWASP API Security Top 10:2023 — https://owasp.org/API-Security/editions/2023/en/0x11-t10/

## 15. Review remediation (2026-12-29)

Review prompt completed read-only; findings ranked in the review report. Remediation plan:

- [x] **Critical — scanner-controlled symlinks.** Mount only a per-run `out/` subdirectory into the scanner; write worker logs outside that mount; read tool output and write logs with regular-file/no-follow checks. Failing fixture: symlink output/log pointing at a host victim file; passing fixture: regular output. Tests in `test_execution.py`, `test_docker_argv.py`.
- [x] **High — fail-open plain-HTTP audit.** Record an `allow`/`forwarding` audit event before connecting upstream for allowed HTTP; abort on audit failure. CONNECT audits before sending 200/piping. Failing fixture: failing audit sink (no upstream request, no tunnel); passing fixture: working sink. Tests in `test_proxy.py`.
- [x] **Medium — fresh lab audit directory permissions.** `lab_up.sh` prepares `data/proxy-audit` for the proxy's uid/gid via compose user override; healthcheck also checks writability. Lab test asserts proxy can write the audit directory.
- [x] **Medium — lab bypass false passes.** Positive probe control in no-direct-route test; resolve test marks success explicitly (`NO_DIRECT_ROUTE`) and fails on missing `getent`/probe failure. Tests in `test_lab_bypass.py`.
- [x] **Medium — API rate limiter.** Bounded LRU buckets; token bucket checked only after successful token verification; invalid attempts limited per client key. Unit + integration tests (lockout via wrong secret no longer consumes real token bucket; bucket cap).
- [x] **Medium — runner output buffering.** Drain stdout/stderr continuously with bounded in-memory retention; large output cannot balloon worker memory or deadlock. Unit tests.
- [x] **Low — canonicalisation/proxy error handling.** ASCII-only ports, reject non-ASCII URLs, validate CONNECT authority (no fragment), ASCII Content-Length; invalid input is a denied/audited 4xx, never an unaudited 500. Unit tests.
- [x] **Low — dedup evidence union.** Merge distinct `request_redacted`/`response_redacted` values (not just notes) before the byte cap; test conflicting same-key evidence.
- [x] **Low — report framing headers.** Add `frame-ancestors 'none'` to CSP and `X-Frame-Options: DENY`; update unit/integration header tests and docs.
- [x] **Low — root worker hardening.** Refuse to build scanner argv when worker uid/gid is 0; test failing (uid 0) and passing cases.
- [x] **Low — proxy CLI default host.** Default `--host` to `127.0.0.1` (compose passes `0.0.0.0` explicitly); unit test.
- [x] **Low — regression tests.** Proxy tests for failing sink, chunked TE, malformed/oversized headers, non-ASCII port, malformed CONNECT; symlink tests above.
- [x] **Docs.** Remove stale "Prompt 2E" wording; update threat model rows (S9, rate limits, reports, container/output hardening, runner), README limitations and lab runbook.
- [x] **Verification.** `ruff format --check`, `ruff check`, `mypy`, unit, integration, lab tests; record real output and report before commit/push.
Verification (2026-12-29, real output):

- `uv run ruff format --check` — 107 files already formatted.
- `uv run ruff check` — all checks passed.
- `uv run mypy src` — success, no issues in 62 source files.
- `uv run pytest tests/unit -p no:warnings` — 426 passed.
- `APPSEC_SAMPLES_DIR=docs/samples uv run pytest tests/integration -p no:warnings` — 77 passed (includes real pinned Semgrep/Trivy/ZAP/Nuclei/BOLA/full-lab runs and regenerated `docs/samples/`).
- Lab stack rebuilt with `scripts/lab_up.sh` (proxy healthy, audit-directory write healthcheck); `uv run pytest tests/lab -m lab -p no:warnings` — 29 passed.
