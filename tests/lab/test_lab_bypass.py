"""Lab proof tests for scope enforcement, network isolation and container hardening.

These tests need Docker and the running lab stack (``scripts/lab_up.sh``). If
either is missing they are skipped with a ``NOT_ASSESSED:`` reason by the
``lab`` fixture; a skip must never be read as a pass.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any

import pytest

from appsec_platform.audit.chain import verify_jsonl_chain
from appsec_platform.core.config import Settings
from appsec_platform.jobs.docker import (
    CAP_DROP,
    CPU_LIMIT,
    MEMORY_LIMIT,
    PIDS_LIMIT,
    SECURITY_OPT,
    docker_base_argv,
)
from tests.lab.helpers import AUDIT_LOG, CURL_IMAGE, PROXY_URL, Lab

pytestmark = [pytest.mark.lab]

PYTHON_IMAGE = (
    "python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
)


def _network(lab: Lab, name: str) -> dict[str, Any]:
    result = lab.docker("network", "inspect", name)
    assert result.returncode == 0, result.stderr
    parsed: list[dict[str, Any]] = json.loads(result.stdout)
    assert len(parsed) == 1
    return parsed[0]


def _new_audit(lab: Lab, before: int) -> list[dict[str, Any]]:
    return lab.audit_entries()[before:]


# --------------------------------------------------------------- network model


def test_scan_and_lab_networks_are_internal_and_separate(lab: Lab) -> None:
    scan = _network(lab, "appsec-scan-net")
    labnet = _network(lab, "appsec-lab-net")
    edge = _network(lab, "appsec-edge-net")

    assert scan["Internal"] is True
    assert scan["IPAM"]["Config"][0]["Subnet"] == "172.31.0.0/24"
    assert labnet["Internal"] is True
    assert labnet["IPAM"]["Config"][0]["Subnet"] == "172.30.0.0/24"
    assert edge["Internal"] is False

    scan_members = {c["Name"]: c["IPv4Address"] for c in scan["Containers"].values()}
    lab_members = {c["Name"]: c["IPv4Address"] for c in labnet["Containers"].values()}
    edge_members = {c["Name"] for c in edge["Containers"].values()}

    # Only the proxy is on the scanner network at a fixed address.
    assert scan_members == {"appsec-egress-proxy": "172.31.0.10/24"}
    # The proxy is the only container attached to both scan-net and lab-net.
    assert set(scan_members) & set(lab_members) == {"appsec-egress-proxy"}
    assert lab_members["appsec-egress-proxy"] == "172.30.0.10/24"
    assert lab_members["appsec-scope-fixture"] == "172.30.0.20/24"
    assert lab_members["lab-juice-shop"] == "172.30.0.30/24"
    # Lab targets are never on the non-internal edge network; only UI forwarders are.
    assert "lab-juice-shop" not in edge_members
    assert "appsec-egress-proxy" not in edge_members
    assert all(name.startswith("appsec-ui-") for name in edge_members), edge_members
    assert "appsec-ui-juice-shop" in edge_members


def test_only_loopback_ui_ports_are_published(lab: Lab) -> None:
    ui = lab.docker("port", "appsec-ui-juice-shop", "3000/tcp")
    assert ui.returncode == 0
    assert ui.stdout.strip().splitlines() == ["127.0.0.1:3000"]

    # The proxy, the fixture target and Juice Shop publish nothing on the host.
    for container in ("appsec-egress-proxy", "appsec-scope-fixture", "lab-juice-shop"):
        result = lab.docker("port", container)
        assert result.returncode == 0
        assert result.stdout.strip() == "", f"{container} publishes: {result.stdout}"

    # If the optional crAPI profile is up, its UI forwarder is loopback-only too.
    if lab.docker("inspect", "appsec-ui-crapi-web").returncode == 0:
        crapi_ui = lab.docker("port", "appsec-ui-crapi-web", "8888/tcp")
        assert crapi_ui.stdout.strip().splitlines() == ["127.0.0.1:8888"]


# ----------------------------------------------------------- direct access fails


# A positive control proves the probe container can start and reach the
# proxy, so a failed direct request is a network-isolation result and not a
# broken probe (Docker daemon down, image pull failure, missing curl, ...).
_PROBE_CONTROL = (
    "-x",
    PROXY_URL,
    "-o",
    "/dev/null",
    "-w",
    "%{http_code}",
    "http://test-target:8000/ok",
)
# curl exit codes for a denied direct route: 6 DNS failure, 7 connect failure,
# 28 timeout. Anything else (125/126/127 docker run failure) is NOT_ASSESSED.
_DIRECT_ROUTE_CURL_CODES = {6, 7, 28}


@pytest.mark.parametrize(
    "url",
    [
        "http://test-target:8000/ok",
        "http://172.30.0.20:8000/ok",
        "http://juice-shop:3000/",
        "http://172.30.0.30:3000/",
        "http://example.com/",
    ],
)
def test_scanner_network_has_no_direct_route(lab: Lab, url: str) -> None:
    control = lab.curl(*_PROBE_CONTROL, timeout=10)
    if control.returncode != 0 or control.stdout.strip() != "200":
        pytest.fail(
            "NOT_ASSESSED: probe control failed, direct-route result is inconclusive: "
            f"rc={control.returncode} stdout={control.stdout!r} stderr={control.stderr!r}"
        )

    result = lab.curl(url, timeout=6)
    assert result.returncode in _DIRECT_ROUTE_CURL_CODES, (
        f"direct request probe did not fail at the network layer: rc={result.returncode} "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert "HTTP/1.1 200" not in result.stdout
    assert result.stdout.strip() == ""


def test_scanner_network_cannot_resolve_lab_or_internet_names(lab: Lab) -> None:
    control = lab.curl(*_PROBE_CONTROL, timeout=10)
    if control.returncode != 0 or control.stdout.strip() != "200":
        pytest.fail(
            "NOT_ASSESSED: probe control failed, DNS isolation result is inconclusive: "
            f"rc={control.returncode} stdout={control.stdout!r} stderr={control.stderr!r}"
        )

    # The script prints NO_DIRECT_ROUTE only after proving getent exists and
    # every name returned "not found" (getent exit code 2). A missing binary
    # (127) or any other error exits non-zero as PROBE_ERROR instead of
    # silently producing empty stdout that looks like a pass.
    script = (
        "command -v getent >/dev/null 2>&1 || { echo PROBE_ERROR_MISSING_GETENT; exit 90; }; "
        "for name in juice-shop test-target example.com; do "
        'out="$(getent hosts "$name" 2>&1)"; rc=$?; '
        'if [ "$rc" -eq 0 ] || [ -n "$out" ]; then echo "RESOLVED $name"; exit 1; fi; '
        'if [ "$rc" -ne 2 ]; then echo "PROBE_ERROR $name rc=$rc"; exit 2; fi; '
        "done; echo NO_DIRECT_ROUTE"
    )
    result = lab.curl_sh(script)
    assert result.returncode == 0, f"probe error: {result.stdout!r} {result.stderr!r}"
    assert result.stdout.strip() == "NO_DIRECT_ROUTE", result.stdout


def test_proxy_can_write_its_audit_directory(lab: Lab) -> None:
    result = lab.docker(
        "exec",
        "appsec-egress-proxy",
        "python",
        "-c",
        "import os, tempfile; f=tempfile.NamedTemporaryFile(dir='/var/log/appsec', delete=True); "
        "f.write(b'probe'); f.flush(); f.close(); print(os.getuid())",
    )
    assert result.returncode == 0, f"proxy cannot write audit dir: {result.stderr}"
    assert result.stdout.strip() != "0"


# ------------------------------------------------------------ proxy allows/blocks


def test_proxy_allows_allowlisted_target_and_audits(lab: Lab) -> None:
    before = len(lab.audit_entries())
    ok = lab.curl("-x", PROXY_URL, "http://test-target:8000/ok")
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout) == {"ok": True, "path": "/ok"}

    post = lab.curl(
        "-x", PROXY_URL, "-X", "POST", "--data", "hello", "http://test-target:8000/echo"
    )
    assert post.returncode == 0, post.stderr
    assert json.loads(post.stdout) == {"method": "POST", "path": "/echo", "length": 5}

    juice = lab.curl(
        "-x", PROXY_URL, "-o", "/dev/null", "-w", "%{http_code}", "http://juice-shop:3000/"
    )
    assert juice.returncode == 0, juice.stderr
    assert juice.stdout.strip() == "200"

    new = _new_audit(lab, before)
    allowed = [e for e in new if e["decision"] == "allow" and e["reason"] == "ok"]
    # Every allowed request was also recorded before forwarding started.
    assert len([e for e in new if e["decision"] == "allow" and e["reason"] == "forwarding"]) == 3
    assert [(e["method"], e["host"], e["port"], e["path"]) for e in allowed] == [
        ("GET", "test-target", 8000, "/ok"),
        ("POST", "test-target", 8000, "/echo"),
        ("GET", "juice-shop", 3000, "/"),
    ]
    assert all(e["resolved_ip"] in ("172.30.0.20", "172.30.0.30") for e in allowed)
    assert all(e["status"] == 200 for e in allowed)


@pytest.mark.parametrize(
    ("args", "reason"),
    [
        (["http://evil.example/"], "target_not_allowed"),
        (["http://test-target:9999/ok"], "target_not_allowed"),
        (["http://juice-shop:8001/"], "target_not_allowed"),
        (["http://test-target:8000/admin"], "path_not_allowed"),
        (["-X", "DELETE", "http://test-target:8000/ok"], "method_not_allowed"),
        (["-X", "PUT", "http://test-target:8000/echo"], "method_not_allowed"),
        (["http://169.254.169.254/latest/meta-data/"], "ip_literal_not_allowed"),
        (["http://2130706433:8000/ok"], "ip_literal_not_allowed"),
    ],
)
def test_proxy_blocks_non_allowlisted_requests_and_audits(
    lab: Lab, args: list[str], reason: str
) -> None:
    before = len(lab.audit_entries())
    result = lab.curl("-o", "-", "-w", "\n%{http_code}", "-x", PROXY_URL, *args)
    body, _, code = result.stdout.rpartition("\n")
    assert code.strip() == "403", (result.stdout, result.stderr)
    payload = json.loads(body)
    assert payload["error"] == "scope_denied"
    assert payload["reason"] == reason

    new = _new_audit(lab, before)
    assert len(new) == 1
    assert new[0]["decision"] == "block"
    assert new[0]["reason"] == reason
    assert new[0]["status"] == 403


@pytest.mark.parametrize(
    ("path", "expected_host", "expected_reason"),
    [
        ("/redirect", "evil.example", "target_not_allowed"),
        ("/redirect-to-target-port", "test-target", "target_not_allowed"),
        ("/redirect-to-metadata", None, "ip_literal_not_allowed"),
        ("/redirect-to-localhost", "localhost", "target_not_allowed"),
        ("/redirect-to-ip-encoding", None, "ip_literal_not_allowed"),
    ],
)
def test_redirects_to_disallowed_destinations_are_blocked(
    lab: Lab, path: str, expected_host: str | None, expected_reason: str
) -> None:
    before = len(lab.audit_entries())
    result = lab.curl(
        "-L",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "-x",
        PROXY_URL,
        f"http://test-target:8000{path}",
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "403"

    new = _new_audit(lab, before)
    # First the allowed request that returned the redirect (audited as
    # forwarding before upstream and completed with status 302), then the
    # blocked hop.
    assert new[0]["decision"] == "allow" and new[0]["reason"] == "forwarding"
    completed = [e for e in new if e["decision"] == "allow" and e["reason"] == "ok"]
    assert len(completed) == 1
    assert completed[0]["path"] == path
    assert completed[0]["status"] == 302
    # The completed-allow event for the first hop and the block for the second
    # hop are written on separate connections and may interleave; assert both.
    blocked_events = [e for e in new if e["decision"] == "block"]
    assert len(blocked_events) == 1
    blocked = blocked_events[0]
    assert blocked["reason"] == expected_reason
    assert blocked["status"] == 403
    assert blocked["host"] == expected_host
    if path == "/redirect-to-target-port":
        assert blocked["port"] == 9999


def test_connect_to_disallowed_host_is_blocked(lab: Lab) -> None:
    before = len(lab.audit_entries())
    result = lab.curl(
        "-p", "-o", "/dev/null", "-w", "%{http_code}", "-x", PROXY_URL, "https://evil.example/"
    )
    assert result.returncode != 0
    assert "403" in result.stdout + result.stderr

    new = _new_audit(lab, before)
    assert len(new) == 1
    assert new[0]["decision"] == "block"
    assert new[0]["reason"] == "target_not_allowed"
    assert new[0]["method"] == "CONNECT"
    assert (new[0]["host"], new[0]["port"]) == ("evil.example", 443)


def test_rate_limit_returns_429_with_retry_after_and_is_audited(lab: Lab) -> None:
    before = len(lab.audit_entries())
    # The fixture target allows 2 rps with burst 5. Wait for a full bucket,
    # then send 20 rapid requests from inside the probe container.
    script = (
        "sleep 3; i=0; while [ $i -lt 20 ]; do "
        'curl -sS -m 5 -o /dev/null -w "%{http_code}:%header{retry-after}\\n" '
        f"-x {PROXY_URL} http://test-target:8000/ok; "
        "i=$((i+1)); done"
    )
    result = lab.curl_sh(script, timeout=40)
    assert result.returncode == 0, result.stderr
    statuses = [line for line in result.stdout.splitlines() if line.strip()]
    assert len(statuses) == 20
    codes = [line.split(":", 1)[0] for line in statuses]
    assert codes[:5] == ["200"] * 5
    assert "429" in codes[5:]
    assert set(codes) <= {"200", "429"}
    for code, header in (line.split(":", 1) for line in statuses):
        if code == "429":
            assert header == "1", "429 responses must carry Retry-After: 1"

    new = _new_audit(lab, before)
    limited = [e for e in new if e["reason"] == "rate_limited"]
    allowed = [e for e in new if e["decision"] == "allow" and e["reason"] == "ok"]
    assert len(limited) == codes.count("429")
    assert len(allowed) == codes.count("200")
    forwarded = [e for e in new if e["decision"] == "allow" and e["reason"] == "forwarding"]
    assert len(forwarded) == codes.count("200")
    assert all(e["decision"] == "block" and e["status"] == 429 for e in limited)
    assert all(e["target_id"] == "lab-scope-fixture" for e in limited)


# ------------------------------------------------------- container hardening


def test_scanner_container_flags_are_actually_applied(lab: Lab) -> None:
    settings = Settings()
    assert settings.scan_network == "appsec-scan-net"
    assert settings.proxy_url == PROXY_URL
    run_id = f"labtest-{uuid.uuid4().hex[:12]}"
    argv = docker_base_argv(
        settings,
        image=PYTHON_IMAGE,
        run_id=run_id,
        mounts=[],
        env={},
        entrypoint="sleep",
    )
    # `docker create` validates and records the exact hardening config without
    # needing to run the process. `--rm` is a `docker run`-only flag, so drop it
    # for the create call and clean the container up explicitly below.
    assert "--rm" in argv
    create_argv = [argv[0], "create", *(arg for arg in argv[2:] if arg != "--rm"), "30"]
    assert create_argv[0] == "docker"
    created = lab.docker(*create_argv[1:], timeout=60)
    assert created.returncode == 0, created.stderr
    cid = created.stdout.strip()
    try:
        inspected = lab.docker("inspect", cid)
        assert inspected.returncode == 0, inspected.stderr
        info = json.loads(inspected.stdout)[0]
        host = info["HostConfig"]
        assert info["Config"]["Image"] == PYTHON_IMAGE
        assert host["NetworkMode"] == "appsec-scan-net"
        assert host["CapDrop"] == [CAP_DROP]
        assert any(opt.startswith(SECURITY_OPT) for opt in host["SecurityOpt"])
        assert host["ReadonlyRootfs"] is True
        assert "/tmp" in host["Tmpfs"]
        assert int(host["PidsLimit"]) == int(PIDS_LIMIT)
        assert int(host["Memory"]) == 1024**3
        assert MEMORY_LIMIT == "1g"
        assert int(host["NanoCpus"]) == int(float(CPU_LIMIT) * 1_000_000_000)
        assert info["Config"]["User"] == f"{os.getuid()}:{os.getgid()}"
        assert host.get("Privileged") in (None, False)
        assert host.get("PublishAllPorts") in (None, False)
        assert host.get("PortBindings") in (None, {})
        # Only the tmpfs is mounted: no Docker socket, no host bind mounts.
        assert info["Mounts"] == []
        assert host.get("Binds") in (None, [])
        joined = json.dumps(info)
        assert "docker.sock" not in joined
        env = info["Config"]["Env"]
        assert f"HTTP_PROXY={PROXY_URL}" in env
        assert f"HTTPS_PROXY={PROXY_URL}" in env
        assert "NO_PROXY=" in env
    finally:
        lab.docker("rm", "-f", cid)
    assert lab.docker("inspect", cid).returncode != 0


# ------------------------------------------------------------------ audit chain


def test_proxy_audit_log_is_a_valid_hash_chain(lab: Lab) -> None:
    assert AUDIT_LOG.is_file(), "proxy audit log is missing"
    verification = verify_jsonl_chain(AUDIT_LOG)
    assert verification.ok is True, verification
    assert verification.checked >= 10


def test_audit_sink_is_inside_repo_data_dir(lab: Lab) -> None:
    # The audit log is the repository's gitignored data directory, not a host
    # path outside the project.
    resolved = Path(AUDIT_LOG).resolve()
    assert resolved.is_relative_to(Path(lab.root).resolve() / "data")


def test_curl_probe_image_is_pinned(lab: Lab) -> None:
    assert "@sha256:" in CURL_IMAGE
    assert len(CURL_IMAGE.rsplit("@sha256:", 1)[1]) == 64
    assert PROXY_URL == "http://egress-proxy:8080"
