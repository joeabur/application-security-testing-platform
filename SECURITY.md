# Security policy

This is a portfolio/lab project that scans only **pre-approved local lab
targets** (OWASP Juice Shop, OWASP crAPI and an owned fixture target). Do not
point it at systems you do not own or have written permission to test.

## Reporting a vulnerability

Please report suspected vulnerabilities in this repository privately:

1. Open a [GitHub security advisory](https://docs.github.com/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
   for the repository, or contact the maintainer directly if advisories are not
   enabled.
2. Include the affected component, reproduction steps against the lab stack
   only, and the impact you believe it has.
3. Do **not** include real credentials, real account identifiers or data from
   systems you do not own.

Please do not open a public issue for an unfixed scope-bypass or authentication
problem. This project has no bug bounty.

## In scope

- Egress proxy scope enforcement bypasses (canonicalisation, DNS pinning,
  redirect handling, rate limiting, audit logging).
- API authentication/authorisation bypasses, upload validation bypasses and
  shell/argument injection into scanner containers.
- Audit chain integrity problems (undetected tampering of `audit_events` or the
  proxy JSONL audit log).

## Out of scope

- Vulnerabilities in the deliberately vulnerable lab targets themselves
  (Juice Shop, crAPI, the fixture target) — those are expected.
- Anything requiring previous compromise of the host, the Docker daemon, the
  worker process (which holds the Docker socket) or the PostgreSQL superuser.
- Denial of service against a single-user lab deployment.
- Findings that only apply to a deliberately modified allowlist that adds
  non-lab targets.

## Known limitations

See [README.md](README.md#limitations) and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). The main accepted limitations are:
HTTPS entries are host/port-only (no path or method enforcement), scanner
containers share a host uid for bind mounts, API rate limits are per-process
in memory, and the proxy JSONL chain and database audit chain are separate
chains.
