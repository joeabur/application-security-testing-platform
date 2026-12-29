# Threat model

Status: current for milestones M0–M4 (prompt 2D). No report/dedup controls are
marked planned; remaining limitations are listed in §7 and §8.

## 1. System summary

The platform accepts scan jobs for targets that are already on a versioned
allowlist, extracts an uploaded source archive for static scanners, and runs
scanners in hardened Docker containers: Semgrep, Trivy, OWASP ZAP baseline
(passive), Nuclei (reviewed template allowlist) and a crAPI BOLA checker.
Scanner containers are attached only to an internal Docker network with no
gateway. Their only route out is an allowlisting egress proxy that
canonicalises each request, resolves the target hostname itself, requires
every resolved address to be inside the target's `lab_cidrs`, applies a
per-target token bucket and writes a hash-chained audit entry. Semgrep is run
with metrics and version checks disabled and receives no target data; Trivy
runs offline against a cached vulnerability database. ZAP, Nuclei and the
BOLA checker send target traffic only through the proxy, and ZAP is strictly
baseline/passive (no active scanning).

Data flows:

1. Operator/CLI → API (loopback or operator network): bearer token, job and
   upload requests.
2. API → PostgreSQL: tokens, uploads, jobs, runs, checks, findings, audit
   events.
3. Worker → PostgreSQL: claims queued jobs with `FOR UPDATE SKIP LOCKED`,
   records transitions and results.
4. Worker → Docker daemon: launches scanner containers with fixed argv.
5. Scanner container → egress proxy (when a scanner makes network requests) →
   allowlisted lab target on `lab-net`.
6. Worker → uploaded source (read-only bind mount) and run output directory
   (read-write bind mount).
7. API → operator: reads stored runs/checks/findings/audit events, dedups and
   maps them, and renders HTML or PDF in-process (no outbound network fetch,
   no browser engine) for `reports:read` clients.

## 2. Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| Scope allowlist (`config/allowlist.yaml`) | The single source of truth for what may be scanned; changing it changes what traffic is legal | Repository; read-only mount into the proxy |
| Egress boundary integrity | Prevents scans or exfiltration reaching anything not allowlisted | `appsec-scan-net` / `appsec-lab-net` (internal), egress proxy |
| Audit trail | Tamper-evident record of scope decisions, auth events and job transitions | `audit_events` table (hash chain), `data/proxy-audit/proxy-audit.jsonl` (hash chain) |
| API tokens | Grant access to create/read/cancel jobs and request reports | Hash only (Argon2id) in `api_tokens`; plaintext shown once by CLI |
| Uploaded source archives | Untrusted content processed by scanners and eventually parsed as findings | `data/uploads/<upload_id>/` (gitignored) |
| Findings and raw scanner output | May contain sensitive snippets from source or target responses | `findings` table; `data/runs/<run_id>/` raw artefacts |
| Host and Docker daemon | Docker socket is root-equivalent on the host; scanner escape would compromise the machine | Worker process + Docker socket (never mounted into scanners) |
| Scanner images, rules, Trivy DB, Nuclei templates | Supply chain; a tampered scanner/template runs arbitrary code or sends unintended traffic | `config/scanners.yaml`, `rules/semgrep/`, `rules/nuclei/`, `config/redaction.yaml`, `data/trivy-cache/` |
| Lab targets (Juice Shop, crAPI, fixture) | Deliberately vulnerable; isolated from the internet and from scanners except through the proxy | `appsec-lab-net` (internal) |

## 3. Actors

- **Operator** — a trusted human with shell access who starts the stack and
  creates tokens via the CLI.
- **API client** — holds a bearer token with a subset of
  `jobs:read`, `jobs:write`, `reports:read`. Semi-trusted: may be compromised
  or send hostile input.
- **Worker** — trusted process that holds the Docker socket and launches
  fixed scanner containers.
- **Scanner container** — trusted pinned image, but processes untrusted source
  code and untrusted target responses. Treated as potentially compromised at
  runtime.
- **Lab target** — deliberately vulnerable and untrusted; its responses can
  contain hostile content. It could also be compromised by a scan.
- **Anonymous network client** — anyone who can reach a published port. Only
  loopback-published lab UI ports and the operator-bound API exist.
- **Supply-chain attacker** — tampers with an image, rule, dependency or
  GitHub Action before it is pinned.

## 4. Trust boundaries

| Boundary | Trusted side | Untrusted side |
|---|---|---|
| API edge | FastAPI app, PostgreSQL | CLI/API clients, uploaded source archives, job parameters |
| Scanner edge | Worker + Docker daemon | Scanner containers processing untrusted source code or target responses |
| Egress edge | Egress proxy | Scanner containers' outbound requests (every request re-validated) |
| Lab edge | Proxy | Deliberately vulnerable Juice Shop / crAPI / fixture responses |
| Report edge (M4) | Operator browser | Finding text/evidence derived from target content (escaped; no scripts/remote assets; PDF has no active content) |

The worker's Docker socket access is the most privileged component; it is
never exposed to scanner containers.

## 5. Security controls in place (M0–M4)

| Area | Control | Evidence |
|---|---|---|
| Scope model | Deny-by-default allowlist, exact host/port, path prefixes, methods, per-target rate limit, required `lab_cidrs` | `src/appsec_platform/scope/`, `tests/unit/test_allowlist.py`, `test_guard.py` |
| URL canonicalisation | Rejects ambiguity instead of cleaning: userinfo, backslashes, `%`-encoded authority, non-ASCII characters (including dot and port variants), ASCII-only ports, CONNECT authorities with fragments/userinfo/extra separators, IPv4 shorthand/hex/octal/decimal, IPv4-mapped IPv6, zone IDs, default-port guessing | `tests/unit/test_canonical.py`, `tests/unit/test_proxy.py` |
| Egress proxy | Re-validates every request; resolves the hostname itself and pins the resolved IP for the connection; rejects if any resolved address is outside `lab_cidrs`; does not follow redirects; per-target token bucket returns 429 with `Retry-After`; allowed HTTP/CONNECT decisions are audited before traffic is forwarded and an audit-sink failure aborts with `503 audit_unavailable` | `src/appsec_platform/proxy/`, `tests/unit/test_proxy.py` |
| Network isolation | `scan-net` and `lab-net` are Docker `internal: true` networks; scanners are started only with `--network appsec-scan-net`; the proxy is the only container on both; UI ports are loopback-only forwarders | `lab/docker-compose.lab.yml`, `scripts/lab_up.sh` |
| Container hardening | Fixed argv: digest-pinned image, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--read-only`, tmpfs `/tmp`, pids/memory/CPU limits, non-root uid/gid (worker refuses uid/gid 0), source/rules/DB read-only, no Docker socket, proxy env only; the only read-write mount is the per-run `out/` subdirectory, and worker logs live outside it | `src/appsec_platform/jobs/docker.py`, `src/appsec_platform/jobs/execution.py`, `tests/unit/test_docker_argv.py`, `tests/unit/test_execution.py`, lab tests |
| No shell | The runner accepts only non-empty `list[str]` with string elements and uses `Popen` with `shell=False`; all scanner arguments come from fixed flags, enums or validated config; stdout/stderr are drained continuously by reader threads and only the capped prefix is retained | `src/appsec_platform/jobs/runner.py`, `tests/unit/test_runner.py` |
| Scanner output handling | Tool output is untrusted: only `out/` is mounted into the scanner; output files are opened with `O_NOFOLLOW` + `O_NONBLOCK`, must be regular files under 64 MiB, and worker log writes use `O_NOFOLLOW`; a symlinked artifact directory is refused before the runner starts | `src/appsec_platform/jobs/execution.py`, `tests/unit/test_execution.py` |
| Upload handling | Zip only, size caps (compressed, extracted, file count), rejects traversal, absolute/backslash/colon names, duplicates, symlinks, special files, encrypted entries and empty archives; extracts in memory and writes only regular files under a server-generated id | `src/appsec_platform/jobs/uploads.py`, `tests/unit/test_uploads.py` |
| API authentication | Bearer tokens (`ast_<16 hex>_<secret>`), Argon2id storage, revocable, per-scope authorisation; auth failures audited without raw tokens | `src/appsec_platform/core/security.py`, `api/auth.py`, `tests/integration/test_api.py` |
| API rate limits | Per-token, per-target and invalid-attempt token buckets in the API process in bounded LRU maps (4096 keys each); token buckets are consumed only after successful verification; 429 with `Retry-After`; rate-limit decisions audited | `src/appsec_platform/api/ratelimit.py`, `src/appsec_platform/api/auth.py`, `tests/unit/test_core.py`, `tests/integration/test_api.py` |
| Audit | PostgreSQL `audit_events` is append-only via trigger (UPDATE/DELETE/TRUNCATE rejected) and hash-chained; concurrent appends serialise on an advisory lock; `verify-audit` CLI detects edits, deletions and reordering. Proxy JSONL audit is hash-chained too. | `src/appsec_platform/audit/`, `migrations/versions/0001_initial.py`, `tests/integration/test_audit_db.py` |
| State honesty | Missing Docker, missing Trivy DB, missing upload, cancellation and scanner errors never become PASS; they become `NOT_ASSESSED` or `ERROR` with a reason | `src/appsec_platform/scanners/`, `jobs/worker.py`, adapter tests |
| Supply chain | Base/scanner/lab images pinned by digest; scanner images and rules are verified by tests; uv lockfile; GitHub Actions pinned to commit SHAs | `Dockerfile`, `config/scanners.yaml`, `lab/docker-compose.lab.yml`, `.github/workflows/ci.yml` |
| Dedup and OWASP mapping (M4) | Dedup by stored fingerprint for unaliased findings; aliased findings recompute `sha256(rule_key, target_id, location_key, parameter)`; merge max severity/confidence, union CWEs/references/sources and distinct redacted evidence values (byte-capped), deterministic primary by source priority; strict alias/map validation; unmapped stays empty | `policy/rule_aliases.yaml`, `policy/owasp_map.yaml`, `src/appsec_platform/findings/`, `tests/unit/test_dedup.py`, `test_owasp_map.py` |
| Reports (M4) | Jinja2 autoescape + `StrictUndefined`, no `\|safe`; only validated `http(s)` references become links; CSP meta + headers `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, nosniff, no-referrer, no-store; no remote assets; pure-Python ReportLab PDF with escaped text, no links/JS/embedded files; canary server zero-fetch tests | `src/appsec_platform/reports/`, `src/appsec_platform/api/jobs.py`, `tests/unit/test_reports.py`, `tests/integration/test_api.py`, `test_real_worker_lab.py` |

## 6. Abuse cases and mitigations

### 6.1 Scope enforcement / egress proxy

| # | Abuse case | Mitigation | Test |
|---|---|---|---|
| S1 | Scanner ignores `HTTP_PROXY` and connects directly to a lab target or the internet | Scanners are only attached to `scan-net`, which has no gateway and no lab target; direct DNS/route fails | Lab probes in `tests/lab/test_lab_bypass.py`; unit tests for network invariants |
| S2 | Redirect from an allowed target to a non-allowlisted host/port/IP | Proxy never follows redirects; a redirect-following client sends a new request that is re-validated and denied + audited | `tests/unit/test_proxy.py`, lab bypass tests |
| S3 | DNS rebinding between check and connect | Proxy resolves once, requires all answers inside `lab_cidrs`, connects to the pinned IP | `tests/unit/test_proxy.py` |
| S4 | Hostname resolves to a mix of allowed and disallowed addresses | All resolved addresses must be inside `lab_cidrs`; otherwise reject and audit | `tests/unit/test_proxy.py` |
| S5 | Ambiguous URL encodings bypass host matching | Canonicaliser rejects userinfo, backslash, `%` in authority, non-ASCII characters/ports, non-canonical IP forms, zone IDs, unicode dots, control chars, default-port guessing, and malformed CONNECT authorities | `tests/unit/test_canonical.py`, `tests/unit/test_proxy.py` |
| S6 | Disallowed method or path outside allowed prefixes (including dot-segment traversal) | Path is normalised and prefix-checked; method must be listed | `tests/unit/test_guard.py`, `test_proxy.py` |
| S7 | `CONNECT` to a non-allowlisted host, or HTTPS path/method smuggling | `CONNECT` is checked against the allowlist; HTTPS entries are explicitly host-level-only and cannot carry path/method rules | `tests/unit/test_allowlist.py`, `test_proxy.py` |
| S8 | Request flood or rate-limit breach | Per-target token bucket in proxy returns 429 with `Retry-After` and writes an audit entry; API also limits per-target job creation | `tests/unit/test_proxy.py`, lab rate-limit test, `tests/integration/test_api.py` |
| S9 | Proxy crash or unwritable audit sink lets traffic through unaudited | Allowed HTTP records an `allow`/`forwarding` event before connecting upstream and CONNECT records `allow` before sending `200`; audit write failures raise, the connection is not forwarded and the client gets `503 audit_unavailable`; proxy healthcheck also verifies the audit directory is writable | `tests/unit/test_proxy.py` (failing-sink fixture, working-sink fixture), `tests/unit/test_audit_chain.py`, `tests/lab/test_lab_bypass.py` |
| S10 | Container escape from a scanner | Non-root (uid/gid 0 refused), `--cap-drop ALL`, `no-new-privileges`, read-only rootfs, no Docker socket, pids/memory/CPU limits | `tests/unit/test_docker_argv.py`, lab inspect test |
| S11 | Compromised scanner plants symlinks in the read-write output mount to overwrite or read host files | Only the per-run `out/` subdirectory is mounted; worker logs and config are outside it; output is read with `O_NOFOLLOW`/regular-file/size checks and logs are written with `O_NOFOLLOW`; a symlinked directory is refused before launch | `tests/unit/test_execution.py` (symlinked output/log/artifact-dir fixtures, regular-output passing fixture), `tests/unit/test_docker_argv.py` |

### 6.2 API and data

| # | Abuse case | Mitigation | Test |
|---|---|---|---|
| A1 | Stolen/guessed token or timing leak | 128-bit random id + 256-bit secret, Argon2id verification, constant-time compare inside Argon2; tokens never logged or stored in clear | `tests/unit/test_core.py`, `tests/integration/test_api.py` |
| A2 | Low-privilege token performs privileged actions | Explicit scope dependency on every route; 403 `insufficient_scope` + audit; role separation tested | `tests/integration/test_api.py` |
| A3 | Revoked token still works | `revoked_at` checked on every request | `tests/integration/test_api.py` |
| A4 | Token/secret echoed in errors or audit | Validation errors strip raw input values; auth audit records only token id/reason; tests assert the raw token never appears in error bodies or audit details; report rendering redacts free text and evidence | `tests/integration/test_api.py`, `test_cli.py`, `tests/unit/test_reports.py` |
| A5 | Brute force / abuse | Per-token, per-target and per-client invalid-attempt rate limits in bounded LRU maps; token bucket consumed only after Argon2id verification succeeds; 429 with `Retry-After` | `tests/unit/test_core.py`, `tests/integration/test_api.py` |
| A6 | Hostile upload escapes the upload directory | In-memory validation then server-named writes; traversal/absolute/symlink/duplicate/encrypted/special entries rejected; caps on compressed/extracted size and count | `tests/unit/test_uploads.py`, `tests/integration/test_api.py` |
| A7 | Zip bomb / disk exhaustion | `max_upload_bytes`, `max_extracted_bytes`, `max_upload_files`; extraction abort checked against actual written bytes | `tests/unit/test_uploads.py`, `tests/integration/test_api.py` |
| A8 | User input reaches a shell or docker flag | Request schema is strict with unknown fields forbidden; job params are enums/ids; scanner argv built in code; subprocess always argv list; tests feed shell metacharacters as values | `tests/unit/test_runner.py`, `test_docker_argv.py`, `tests/integration/test_api.py` |
| A9 | Duplicate job creation or race on idempotency key | Unique constraint on `(requested_by_token, idempotency_key)`; race resolved by re-reading the existing job; keys scoped per token | `tests/integration/test_api.py` |
| A10 | Audit log tampering or silent deletion | Append-only triggers; hash chain with advisory-lock serialisation; verification detects UPDATE, DELETE, TRUNCATE (once disabled) and reordering | `tests/integration/test_audit_db.py`, `test_cli.py` |
| A11 | Cancel race leaves a job running or findings inconsistent | Worker checks cancellation before each run and before persisting; cancellation marks pending runs `NOT_ASSESSED`; persisted outcome for a cancelled job is overwritten to `NOT_ASSESSED` | `tests/integration/test_worker.py` |

### 6.3 Dynamic scanning (M3)

| # | Abuse case | Mitigation | Test |
|---|---|---|---|
| D1 | ZAP/Nuclei contacts the target directly or bypasses scope | Both containers run only on `appsec-scan-net`, use the egress proxy (`-proxy` / ZAP proxy chain), and the start URL is derived from an allowlisted target entry | `tests/unit/test_docker_argv.py`, `tests/unit/test_execution.py`, `tests/integration/test_real_worker_lab.py` |
| D2 | ZAP exit 3 / dead proxy is misreported as clean or findings | Missing report with proxy-failure markers in stdout → `NOT_ASSESSED` (`proxy_unavailable`); other failures/timeouts → `ERROR`; findings are only accepted when the exit code agrees | `tests/unit/test_zap_adapter.py` |
| D3 | Nuclei loads an unreviewed template, destructive protocol or Interactsh callback | Allowlist validated host-side (sha256, id, path stays inside the dir, `http` only, no `{{interactsh`); only listed files mounted read-only; template updates disabled; `-ni` passed | `tests/unit/test_nuclei_adapter.py`, `test_docker_argv.py` |
| D4 | BOLA credentials leak via argv, logs or evidence | Credential values passed only by `docker run -e NAME` from the worker env; result/config files contain env names only; checker output has masked ids/field names; evidence is redacted host-side | `tests/unit/test_bola_checker.py`, `test_bola_adapter.py`, `test_docker_argv.py`, `tests/integration/test_worker.py` |
| D5 | BOLA endpoint outside scope or unsupported target | Worker preflight validates target `lab-crapi` and every method/URL with `ScopeGuard` before launching the container; mismatch/out-of-scope → `NOT_ASSESSED` | `tests/integration/test_worker.py` |
| D6 | Tool/target text injects secrets or oversized data into stored findings | Every evidence string goes through `Redactor` (`config/redaction.yaml`) with byte cap `4096` and `…[truncated]`; canary-token tests assert redaction; invalid config → `ERROR` without running | `tests/unit/test_redact.py`, `test_zap_adapter.py`, `test_nuclei_adapter.py`, `test_bola_adapter.py`, `test_execution.py` |
| D7 | Missing BOLA user config is reported as PASS | Missing/empty `CRAPI_BOLA_*` env vars or missing proxy → `NOT_ASSESSED` (`bola_user_config_missing` / `proxy_not_configured`), never `PASS` | `tests/unit/test_bola_checker.py`, `tests/integration/test_real_worker_lab.py` |

### 6.4 Reports, dedup and mapping (M4)

| # | Abuse case | Mitigation | Test |
|---|---|---|---|
| R1 | Hostile target/tool content executes script in the HTML report (XSS, event handlers, `javascript:` links, frames, SVG, CSS `url()` fetches) | Jinja2 autoescape with `select_autoescape` and `StrictUndefined`; no `\|safe`; target/tool strings escaped as text; tag/attribute whitelist; `href` only emitted for `^https?://\S+$` references; CSP meta and response headers including `frame-ancestors 'none'` and `X-Frame-Options: DENY`; no remote scripts/fonts/images | `tests/unit/test_reports.py` (hostile fixture + HTML parser whitelist + canary), `tests/integration/test_api.py` |
| R2 | Report rendering or viewing causes outbound network requests (SSRF / tracking / canary) | HTML contains no external resources (inline CSS only); PDF is built from the sanitised model with ReportLab and never fetches HTML/URLs; canary server records zero hits for both renderers | `tests/unit/test_reports.py` canary tests |
| R3 | PDF carries active content (JavaScript, launch actions, embedded files, remote links/annotations) | Reportlab flowables only: escaped `Paragraph`, plain-text `Preformatted`, `Table`, no links/annotations/JS; test asserts `/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/URI`, `/Annots`, `/AcroForm`, `/EmbeddedFile`, `/RichMedia`, `/XFA` absent | `tests/unit/test_reports.py`, `tests/integration/test_api.py`, `test_real_worker_lab.py` |
| R4 | Template syntax in finding data (`{{7*7}}`) is evaluated server-side | Jinja2 renders finding data as values, never as template source; test asserts literal `{{7*7}}` appears while `49` does not | `tests/unit/test_reports.py` |
| R5 | Secrets/PII leak into report HTML/PDF or API responses | Report service passes every free-text field through `Redactor` (`config/redaction.yaml`) and only emits redacted evidence; `CRAPI_BOLA_*` credential canary test asserts absence from findings, HTML and PDF | `tests/unit/test_reports.py`, `tests/integration/test_real_worker_lab.py` |
| R6 | Renderer error returns an empty/successful report or hides the failure | Render exception → HTTP 500 `report_render_failed` and audited `report.requested` deny `render_failed` with job/format; audit chain still verifies | `tests/integration/test_api.py::test_report_render_failure_returns_500_and_audits_deny` |
| R7 | Dedup merges unrelated issues or picks a non-deterministic primary | Unaliased rules keep `<tool>:<rule_id>` and only merge on the same stored fingerprint; aliased rules recompute the canonical fingerprint from rule key/target/location/parameter; primary sorted by `(source_priority, tool, rule_id, scan_run_id, finding_id)`; same-tool ties by finding id; invalid alias policy rejected at load | `tests/unit/test_dedup.py` (both input orders, different target/param, unknown tools) |
| R8 | OWASP map guesses a category or accepts a malformed policy | Rule key first, CWE fallback only when no rule entry matched; unmapped emits `[]`/Unmapped; strict map validation (framework/category enum, entry keys, duplicate entries, CWE positive ints, version) | `tests/unit/test_owasp_map.py`, `tests/unit/test_dedup.py` |
| R9 | Report download mutates the audit summary shown in the report itself | Report context excludes `report.requested` events from the scope audit summary; success/deny events are still recorded in the audit log after rendering | `tests/unit/test_reports.py`, `tests/integration/test_api.py` |
| R10 | Report access without the right scope or for a missing job | Endpoint requires `reports:read`; `404 job_not_found` before audit for missing job; invalid format rejected with 422; scope denials audited | `tests/integration/test_api.py` |

### 6.5 Supply chain and operations

| # | Abuse case | Mitigation |
|---|---|---|
| C1 | Malicious image or mutable tag | Every image in `Dockerfile`, `config/scanners.yaml`, `lab/docker-compose.lab.yml` is pinned by digest; tests fail on unpinned images |
| C2 | Malicious GitHub Action | Workflow actions pinned to full commit SHAs; permissions limited; no secrets needed for CI |
| C3 | Tampered scanner output or parse drift | Parsers reject malformed/ambiguous output as `ERROR`; fixtures captured from the pinned tool versions; empty output with exit 0 is an error (never PASS) |
| C4 | Trivy DB absent or stale | Offline scan only; missing DB is `NOT_ASSESSED` (`trivy_db_missing`); DB fetch script requires `--apply` and does not run automatically during scans |
| C5 | Secrets in repo | Only throw-away lab credentials in compose/test fixtures; `.env` and `data/` ignored; tokens generated at runtime |

## 7. Explicitly out of scope (v1)

- Scanning hosts outside the allowlist (the allowlist is the boundary; adding an
  entry is a reviewed code change).
- Multi-tenant identity, SSO, user accounts, a web UI.
- Host compromise via the Docker daemon or worker: the worker is trusted and
  holds the socket; protecting the host from a malicious operator is out of
  scope.
- Kernel/container-runtime escapes beyond the Docker hardening flags above.
- TLS interception of HTTPS targets: `CONNECT` is host/port-only by design.
- Protection of `/proc` or other containers on `scan-net` from a compromised
  scanner; only the proxy is on `scan-net` and it exposes only port 8080.
- Availability/HA of the API, worker or PostgreSQL.
- Browser rendering of the HTML report is out of scope: the report is a static
  HTML download/response with CSP, not a hosted multi-user web UI. PDF
  rendering does not execute HTML/JavaScript in a browser engine.

## 8. Accepted residual risks

1. **Shared host uid for bind mounts.** Scanner containers run with
   `--user <host uid>:<host gid>` (the worker refuses uid/gid 0) so they can
   read bind-mounted inputs and write output on Colima/macOS where `/tmp`
   mounts are not writable by other uids. The read-write mount is limited to
   the per-run `out/` subdirectory and symlinks are not followed, but the
   container user still shares the host uid; enabling user namespaces or a
   dedicated non-host uid is future work.
2. **Trivy cache is mounted read-only by path.** Trivy's cache directory is
   host state fetched by `scripts/fetch_trivy_db.sh --apply`; the script does
   not verify a signature on the DB bundle. The image is pulled over TLS from
   the official registry; a digest-pinned DB snapshot can be added later.
3. **In-memory API rate limits.** `ApiRateLimiter` state is per API process;
   multiple API replicas would each have their own bucket. Bucket maps are
   bounded LRU caches (evicting the oldest key at 4096 entries), so the cap is
   a memory bound, not a distributed rate limit. The proxy's per-target limiter
   is separate and per process too.
4. **Split audit chains.** The proxy writes a JSONL hash chain
   (`data/proxy-audit/proxy-audit.jsonl`, verifiable with
   `appsec_platform.audit.chain.verify_jsonl_chain`) and the API/worker/CLI
   write the PostgreSQL `audit_events` chain. Each is independently
   tamper-evident, but they are not cross-anchored to each other; unifying
   them is future work.
5. **Dedup is curated, not exhaustive.** `GET /api/v1/jobs/{id}/findings` and
   reports deduplicate at read time. Same-fingerprint rows merge and source
   priority is deterministic, but `policy/rule_aliases.yaml` currently defines
   no cross-tool aliases, so semantically equivalent issues from two tools
   under different rule IDs remain separate findings until a reviewed alias is
   added. Unmapped rules/CWEs remain Unmapped in OWASP mapping.
6. **Proxy decisions are not in the DB audit chain.** Until the proxy sink is
   wired to PostgreSQL, proxy allow/deny events live only in the proxy JSONL
   file on the host (directory `data/proxy-audit/`).
7. **PDF is a pure-Python ReportLab fallback.** WeasyPrint's native
   pango/cairo libraries were not available, so the PDF is rendered from the
   same sanitised report context/model as the HTML using ReportLab's built-in
   fonts and flowables (single-column A4, no browser engine). It does not
   fetch HTML or any remote resource and emits no links, annotations, active
   content or embedded files (canary/marker-tested); visual fidelity is
   simpler than a browser-rendered PDF.
8. **Dynamic scanners are deliberately narrow.** ZAP runs baseline/passive
   checks only (the active profile is not implemented). Nuclei can only run
   templates listed in `rules/nuclei/allowlist.yaml` (sha256-pinned, `http`
   only, no Interactsh); arbitrary community templates are not loaded. The
   BOLA checker only checks the crAPI vehicle-location object read and only
   against target `lab-crapi`; its two lab users come from `CRAPI_BOLA_*`
   environment variables in the worker process (missing values →
   `NOT_ASSESSED`, never `PASS`). Dynamic start URLs are derived from the
   allowlist entry, never from job input.
