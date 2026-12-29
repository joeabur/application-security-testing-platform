from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

from appsec_platform.proxy.audit import MemoryAuditSink
from appsec_platform.proxy.proxy import EgressProxy, StreamPair
from appsec_platform.scope.models import Allowlist, AllowlistEntry


class FakeResolver:
    def __init__(self, answers: dict[str, list[str]]) -> None:
        self.answers = answers
        self.calls: list[str] = []

    def resolve(self, host: str) -> list[str]:
        self.calls.append(host)
        if host not in self.answers:
            raise OSError("no such host")
        return list(self.answers[host])


@dataclass
class Upstream:
    requests: list[dict[str, Any]] = field(default_factory=list)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        request_line = await reader.readline()
        if not request_line:
            writer.close()
            return
        raw_headers: list[str] = []
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            raw_headers.append(line.decode("latin-1").rstrip("\r\n"))
        headers: dict[str, str] = {}
        for header in raw_headers:
            if ":" in header:
                name, value = header.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        body = b""
        if "content-length" in headers:
            body = await reader.readexactly(int(headers["content-length"]))
        self.requests.append(
            {"line": request_line.decode("latin-1").strip(), "headers": headers, "body": body}
        )
        parts = request_line.decode("latin-1").split(" ")
        path = parts[1] if len(parts) > 1 else "/"

        if path.startswith("/redirect-allowed"):
            writer.write(
                b"HTTP/1.1 302 Found\r\n"
                b"Location: http://target.test:8081/ok\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        elif path.startswith("/redirect"):
            writer.write(
                b"HTTP/1.1 302 Found\r\n"
                b"Location: http://evil.test/secret\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        else:
            payload = json.dumps(
                {
                    "ok": True,
                    "path": path,
                    "host": headers.get("host"),
                    "xtest": headers.get("x-test"),
                }
            ).encode()
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(payload)}\r\n".encode()
                + b"Connection: close\r\n\r\n"
                + payload
            )
        await writer.drain()
        writer.close()
        await writer.wait_closed()


def entry(**overrides: object) -> AllowlistEntry:
    base: dict[str, object] = {
        "id": "lab-target",
        "scheme": "http",
        "host": "target.test",
        "port": 8081,
        "allowed_path_prefixes": ["/ok", "/redirect", "/redirect-allowed", "/echo"],
        "allowed_methods": ["GET", "POST"],
        "rate_limit": {"requests_per_second": 100, "burst": 100},
        "lab_cidrs": ["10.0.0.0/8"],
    }
    base.update(overrides)
    return AllowlistEntry.model_validate(base)


def standard_allowlist() -> Allowlist:
    return Allowlist(
        targets=[
            entry(),
            entry(
                id="secure",
                scheme="https",
                host="secure.test",
                port=443,
                allowed_path_prefixes=[],
                allowed_methods=[],
                host_level_only=True,
            ),
        ]
    )


@dataclass
class Harness:
    proxy: EgressProxy
    proxy_port: int
    upstream: Upstream
    sink: MemoryAuditSink
    resolver: FakeResolver
    connector_calls: list[tuple[str, int]]
    clock: list[float]


async def start_harness(
    allowlist: Allowlist,
    resolver: FakeResolver,
    *,
    clock: list[float] | None = None,
) -> AsyncIterator[Harness]:
    upstream = Upstream()
    server = await asyncio.start_server(upstream.handle, "127.0.0.1", 0)
    sockets = server.sockets or []
    upstream_port = int(sockets[0].getsockname()[1])
    connector_calls: list[tuple[str, int]] = []

    async def connector(ip: str, port: int) -> StreamPair:
        connector_calls.append((ip, port))
        return await asyncio.open_connection("127.0.0.1", upstream_port)

    sink = MemoryAuditSink()
    clock_box = clock if clock is not None else [1_000.0]
    proxy = EgressProxy(
        allowlist,
        sink,
        resolver=resolver,
        connector=connector,
        clock=lambda: clock_box[0],
    )
    proxy_port = await proxy.start("127.0.0.1", 0)
    harness = Harness(proxy, proxy_port, upstream, sink, resolver, connector_calls, clock_box)
    try:
        yield harness
    finally:
        await proxy.close()
        server.close()
        await server.wait_closed()


@pytest.fixture
async def harness() -> AsyncIterator[Harness]:
    resolver = FakeResolver({"target.test": ["10.0.0.5"], "secure.test": ["10.0.0.6"]})
    async for item in start_harness(standard_allowlist(), resolver):
        yield item


OK_REQUEST = (
    b"GET http://target.test:8081/ok HTTP/1.1\r\n"
    b"Host: target.test:8081\r\n"
    b"Connection: close\r\n\r\n"
)


async def raw_request(port: int, data: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(data)
    await writer.drain()
    chunks: list[bytes] = []
    while True:
        chunk = await asyncio.wait_for(reader.read(65_536), timeout=5)
        if not chunk:
            break
        chunks.append(chunk)
    writer.close()
    await writer.wait_closed()
    return b"".join(chunks)


@pytest.mark.asyncio
async def test_allowed_request_is_forwarded_to_pinned_ip(harness: Harness) -> None:
    async with httpx.AsyncClient(
        proxy=f"http://127.0.0.1:{harness.proxy_port}", follow_redirects=False
    ) as client:
        response = await client.get("http://target.test:8081/ok?x=1", headers={"X-Test": "abc"})

    assert response.status_code == 200
    payload = response.json()
    assert payload["ok"] is True
    assert payload["path"] == "/ok?x=1"
    assert payload["host"] == "target.test:8081"
    assert payload["xtest"] == "abc"

    assert harness.connector_calls == [("10.0.0.5", 8081)]
    assert harness.resolver.calls == ["target.test"]
    assert harness.sink.events[0]["decision"] == "allow"
    assert harness.sink.events[0]["reason"] == "forwarding"
    allow_events = [
        e for e in harness.sink.events if e["decision"] == "allow" and e["reason"] == "ok"
    ]
    assert len(allow_events) == 1
    assert allow_events[0]["target_id"] == "lab-target"
    assert allow_events[0]["resolved_ip"] == "10.0.0.5"
    assert allow_events[0]["status"] == 200
    # Query strings are not written to the audit log.
    assert "x=1" not in json.dumps(allow_events[0])
    assert allow_events[0]["path"] == "/ok"


@pytest.mark.asyncio
async def test_post_body_is_forwarded(harness: Harness) -> None:
    async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{harness.proxy_port}") as client:
        response = await client.post("http://target.test:8081/echo", content=b'{"a":1}')
    assert response.status_code == 200
    assert harness.upstream.requests[-1]["body"] == b'{"a":1}'


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "url", "status", "reason"),
    [
        ("GET", "http://evil.test/ok", 403, "target_not_allowed"),
        ("GET", "http://target.test:9999/ok", 403, "target_not_allowed"),
        ("GET", "http://target.test:8081/admin", 403, "path_not_allowed"),
        ("DELETE", "http://target.test:8081/ok", 403, "method_not_allowed"),
        ("GET", "http://2130706433:8081/ok", 403, "ip_literal_not_allowed"),
        ("GET", "http://0x7f000001:8081/ok", 403, "ip_literal_not_allowed"),
        ("GET", "http://target.test@evil.test:8081/ok", 403, "userinfo_not_allowed"),
        ("GET", "http://target.test:8081/%2e%2e/admin", 403, "path_traversal"),
    ],
)
async def test_denied_requests_are_audited(
    harness: Harness, method: str, url: str, status: int, reason: str
) -> None:
    response = await raw_request(
        harness.proxy_port,
        f"{method} {url} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode(),
    )
    head, _, body = response.partition(b"\r\n\r\n")
    assert head.startswith(f"HTTP/1.1 {status} ".encode())
    assert json.loads(body)["reason"] == reason
    last = harness.sink.events[-1]
    assert last["decision"] == "block"
    assert last["reason"] == reason
    assert harness.connector_calls == []


@pytest.mark.asyncio
async def test_redirect_to_disallowed_host_is_blocked(harness: Harness) -> None:
    async with httpx.AsyncClient(
        proxy=f"http://127.0.0.1:{harness.proxy_port}", follow_redirects=True
    ) as client:
        response = await client.get("http://target.test:8081/redirect")

    assert response.status_code == 403
    assert response.json()["reason"] == "target_not_allowed"
    assert harness.upstream.requests[0]["line"].startswith("GET /redirect ")
    blocked = [e for e in harness.sink.events if e["decision"] == "block"]
    assert blocked[-1]["reason"] == "target_not_allowed"
    assert blocked[-1]["host"] == "evil.test"


@pytest.mark.asyncio
async def test_redirect_to_allowed_target_is_followed(harness: Harness) -> None:
    async with httpx.AsyncClient(
        proxy=f"http://127.0.0.1:{harness.proxy_port}", follow_redirects=True
    ) as client:
        response = await client.get("http://target.test:8081/redirect-allowed")
    assert response.status_code == 200
    assert response.json()["path"] == "/ok"
    assert [e["decision"] for e in harness.sink.events] == ["allow", "allow", "allow", "allow"]
    assert [e["status"] for e in harness.sink.events] == [None, 302, None, 200]


@pytest.mark.asyncio
async def test_dns_is_resolved_once_and_pinned(harness: Harness) -> None:
    harness.resolver.answers["target.test"] = ["10.0.0.5", "8.8.8.8"]
    response = await raw_request(
        harness.proxy_port,
        OK_REQUEST,
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert harness.connector_calls == []
    assert harness.sink.events[-1]["reason"] == "resolved_ip_not_allowed"


@pytest.mark.asyncio
async def test_dns_change_between_requests_is_rejected(harness: Harness) -> None:
    harness.resolver.answers["target.test"] = ["10.0.0.5"]
    first = await raw_request(
        harness.proxy_port,
        OK_REQUEST,
    )
    assert first.startswith(b"HTTP/1.1 200 ")

    harness.resolver.answers["target.test"] = ["8.8.8.8"]
    second = await raw_request(
        harness.proxy_port,
        OK_REQUEST,
    )
    assert second.startswith(b"HTTP/1.1 403 ")
    assert harness.connector_calls == [("10.0.0.5", 8081)]
    assert harness.sink.events[-1]["reason"] == "resolved_ip_not_allowed"


@pytest.mark.asyncio
async def test_dns_rebinding_during_one_request_uses_the_first_answer() -> None:
    changing = {"target.test": ["10.0.0.5"]}

    class MutatingResolver(FakeResolver):
        def resolve(self, host: str) -> list[str]:
            self.calls.append(host)
            answer = list(self.answers[host])
            self.answers[host] = ["8.8.8.8"]
            return answer

    resolver = MutatingResolver(changing)
    async for h in start_harness(standard_allowlist(), resolver):
        response = await raw_request(
            h.proxy_port,
            OK_REQUEST,
        )
        assert response.startswith(b"HTTP/1.1 200 ")
        assert h.connector_calls == [("10.0.0.5", 8081)]
        assert resolver.calls == ["target.test"]


@pytest.mark.asyncio
async def test_rate_limit_returns_429_and_recovers() -> None:
    limited = Allowlist(targets=[entry(rate_limit={"requests_per_second": 1.0, "burst": 1})])
    resolver = FakeResolver({"target.test": ["10.0.0.5"]})
    clock = [1000.0]
    async for h in start_harness(limited, resolver, clock=clock):
        first = await raw_request(h.proxy_port, OK_REQUEST)
        assert first.startswith(b"HTTP/1.1 200 ")
        second = await raw_request(h.proxy_port, OK_REQUEST)
        assert second.startswith(b"HTTP/1.1 429 ")
        assert b"Retry-After: 1" in second
        assert h.sink.events[-1]["reason"] == "rate_limited"

        clock[0] += 1.0
        third = await raw_request(h.proxy_port, OK_REQUEST)
        assert third.startswith(b"HTTP/1.1 200 ")


@pytest.mark.asyncio
async def test_origin_form_request_is_rejected(harness: Harness) -> None:
    response = await raw_request(
        harness.proxy_port, b"GET /ok HTTP/1.1\r\nHost: target.test:8081\r\n\r\n"
    )
    assert response.startswith(b"HTTP/1.1 400 ")
    assert b"absolute_form_required" in response


@pytest.mark.asyncio
async def test_connect_to_disallowed_host_is_blocked(harness: Harness) -> None:
    response = await raw_request(
        harness.proxy_port,
        b"CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test:443\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert json.loads(response.partition(b"\r\n\r\n")[2])["reason"] == "target_not_allowed"
    assert harness.connector_calls == []


@pytest.mark.asyncio
async def test_connect_to_http_allowlisted_host_is_blocked(harness: Harness) -> None:
    response = await raw_request(
        harness.proxy_port,
        b"CONNECT target.test:8081 HTTP/1.1\r\nHost: target.test:8081\r\n\r\n",
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert harness.connector_calls == []


@pytest.mark.asyncio
async def test_connect_to_allowlisted_https_host_tunnels(harness: Harness) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", harness.proxy_port)
    writer.write(b"CONNECT secure.test:443 HTTP/1.1\r\nHost: secure.test:443\r\n\r\n")
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
    assert head.startswith(b"HTTP/1.1 200 Connection Established")
    writer.write(b"GET /ok HTTP/1.1\r\nHost: secure.test\r\nConnection: close\r\n\r\n")
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), timeout=5)
    assert data.startswith(b"HTTP/1.1 200 ")
    assert b'"ok": true' in data
    writer.close()
    await writer.wait_closed()

    assert harness.connector_calls == [("10.0.0.6", 443)]
    allow = [e for e in harness.sink.events if e["decision"] == "allow"][-1]
    assert allow["method"] == "CONNECT"
    assert allow["resolved_ip"] == "10.0.0.6"


@pytest.mark.asyncio
async def test_upstream_failure_returns_502_and_is_audited() -> None:
    async def failing_connector(ip: str, port: int) -> StreamPair:
        raise OSError("connection refused")

    sink = MemoryAuditSink()
    proxy = EgressProxy(
        standard_allowlist(),
        sink,
        resolver=FakeResolver({"target.test": ["10.0.0.5"]}),
        connector=failing_connector,
    )
    port = await proxy.start("127.0.0.1", 0)
    try:
        response = await raw_request(
            port,
            OK_REQUEST,
        )
    finally:
        await proxy.close()
    assert response.startswith(b"HTTP/1.1 502 ")
    last = sink.events[-1]
    assert last["decision"] == "block"
    assert last["reason"] == "upstream_error"


class FailingAuditSink:
    def record(self, event: Mapping[str, Any]) -> None:
        raise OSError("audit disk full")


@pytest.mark.asyncio
async def test_allowed_http_request_fails_closed_when_audit_sink_fails() -> None:
    connector_calls: list[tuple[str, int]] = []

    async def connector(ip: str, port: int) -> StreamPair:
        connector_calls.append((ip, port))
        raise AssertionError("upstream must not be contacted without an audit record")

    proxy = EgressProxy(
        standard_allowlist(),
        FailingAuditSink(),
        resolver=FakeResolver({"target.test": ["10.0.0.5"]}),
        connector=connector,
    )
    port = await proxy.start("127.0.0.1", 0)
    try:
        response = await raw_request(port, OK_REQUEST)
    finally:
        await proxy.close()
    assert response.startswith(b"HTTP/1.1 503 ")
    assert b"audit_unavailable" in response
    assert connector_calls == []


@pytest.mark.asyncio
async def test_connect_fails_closed_when_audit_sink_fails() -> None:
    connector_calls: list[tuple[str, int]] = []

    async def connector(ip: str, port: int) -> StreamPair:
        connector_calls.append((ip, port))
        raise AssertionError("upstream must not be contacted without an audit record")

    proxy = EgressProxy(
        standard_allowlist(),
        FailingAuditSink(),
        resolver=FakeResolver({"secure.test": ["10.0.0.6"]}),
        connector=connector,
    )
    port = await proxy.start("127.0.0.1", 0)
    try:
        response = await raw_request(
            port,
            b"CONNECT secure.test:443 HTTP/1.1\r\nHost: secure.test:443\r\n\r\n",
        )
    finally:
        await proxy.close()
    assert response.startswith(b"HTTP/1.1 503 ")
    assert b"audit_unavailable" in response
    assert connector_calls == []


@pytest.mark.asyncio
async def test_non_ascii_and_malformed_inputs_are_denied_and_audited(
    harness: Harness,
) -> None:
    cases: list[tuple[bytes, int, str]] = [
        (
            b"GET http://target.test:\xb2/ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            403,
            "invalid_url",
        ),
        (
            "GET http://target.test:8081/😀 HTTP/1.1\r\nHost: x\r\n\r\n".encode(),
            403,
            "invalid_url",
        ),
        (
            b"CONNECT secure.test#evil:443 HTTP/1.1\r\nHost: x\r\n\r\n",
            403,
            "invalid_url",
        ),
        (
            b"POST http://target.test:8081/echo HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            400,
            "chunked_not_supported",
        ),
        (
            b"GET http://target.test:8081/ok HTTP/1.1\r\nBad Header\r\n\r\n",
            400,
            "malformed_header",
        ),
        (
            b"GET http://target.test:8081/ok HTTP/1.1\r\nContent-Length: \xb2\r\n\r\n",
            400,
            "malformed_header",
        ),
        (
            b"NOT-A-REQUEST-LINE\r\n\r\n",
            400,
            "malformed_request_line",
        ),
    ]
    for payload, status, reason in cases:
        response = await raw_request(harness.proxy_port, payload)
        head, _, body = response.partition(b"\r\n\r\n")
        assert head.startswith(f"HTTP/1.1 {status} ".encode()), (payload, response)
        assert last_reason(harness) == reason, payload
        if "scope_denied" in body.decode("latin-1"):
            assert json.loads(body)["reason"] == reason
    assert harness.connector_calls == []


def last_reason(harness: Harness) -> str | None:
    event = harness.sink.events[-1]
    assert event["decision"] == "block"
    return str(event["reason"])


@pytest.mark.asyncio
async def test_oversized_header_and_body_are_denied_and_audited() -> None:
    sink = MemoryAuditSink()
    proxy = EgressProxy(
        standard_allowlist(),
        sink,
        resolver=FakeResolver({"target.test": ["10.0.0.5"]}),
        connector=None,
        max_header_bytes=128,
        max_body_bytes=4,
    )
    port = await proxy.start("127.0.0.1", 0)
    try:
        big_header = (
            b"GET http://target.test:8081/ok HTTP/1.1\r\nX-Big: " + b"a" * 200 + b"\r\n\r\n"
        )
        response = await raw_request(port, big_header)
        assert response.startswith(b"HTTP/1.1 400 ")
        assert sink.events[-1]["reason"] == "headers_too_large"

        big_body = b"POST http://target.test:8081/echo HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"
        response = await raw_request(port, big_body)
        assert response.startswith(b"HTTP/1.1 413 ")
        assert sink.events[-1]["reason"] == "body_too_large"
        assert sink.events[-1]["decision"] == "block"
    finally:
        await proxy.close()


def test_proxy_cli_binds_loopback_by_default_and_allows_explicit_override() -> None:
    from appsec_platform.proxy.__main__ import _build_parser

    parser = _build_parser()
    default = parser.parse_args(["--allowlist", "config/allowlist.yaml"])
    assert default.host == "127.0.0.1"
    explicit = parser.parse_args(
        ["--allowlist", "config/allowlist.yaml", "--host", "0.0.0.0"]  # noqa: S104
    )
    assert explicit.host == "0.0.0.0"  # noqa: S104 - parser default test


def test_token_bucket_unit() -> None:
    from appsec_platform.proxy.ratelimit import TokenBucket

    clock = [0.0]
    bucket = TokenBucket(rate=2.0, capacity=3, clock=lambda: clock[0])
    assert [bucket.try_acquire() for _ in range(3)] == [True, True, True]
    assert bucket.try_acquire() is False
    clock[0] += 0.5
    assert bucket.try_acquire() is True
    assert bucket.try_acquire() is False
