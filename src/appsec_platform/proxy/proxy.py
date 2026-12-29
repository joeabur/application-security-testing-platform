"""Allowlisting egress proxy: the only network path for scanner containers.

Every HTTP request (absolute-form) is canonicalised, matched against the
allowlist, resolved through the configured resolver, and connected to the
pinned IP. Redirects are not followed here: if a client follows one, the next
request arrives back at this proxy and is checked again.

HTTPS is supported only via CONNECT for host-level, host+port allowlist
entries; paths and methods are not visible inside the tunnel.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from appsec_platform.proxy.audit import AuditSink
from appsec_platform.proxy.ratelimit import TokenBucket
from appsec_platform.scope.canonical import (
    CanonicalTarget,
    canonicalize_connect_authority,
    canonicalize_url,
)
from appsec_platform.scope.errors import ScopeViolation
from appsec_platform.scope.guard import ScopeGuard
from appsec_platform.scope.models import Allowlist
from appsec_platform.scope.resolver import Resolver

logger = logging.getLogger(__name__)


class AuditWriteError(RuntimeError):
    """Raised when an audit event cannot be persisted (request is not served)."""


StreamPair = tuple[asyncio.StreamReader, asyncio.StreamWriter]
Connector = Callable[[str, int], Awaitable[StreamPair]]
Clock = Callable[[], float]
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
    }
)
_REASONS = {
    200: "OK",
    400: "Bad Request",
    403: "Forbidden",
    413: "Payload Too Large",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
}


async def default_connector(ip: str, port: int) -> StreamPair:
    reader, writer = await asyncio.open_connection(ip, port)
    return reader, writer


class EgressProxy:
    def __init__(
        self,
        allowlist: Allowlist,
        audit_sink: AuditSink,
        *,
        resolver: Resolver | None = None,
        connector: Connector | None = None,
        clock: Clock = time.monotonic,
        read_timeout: float = 30.0,
        max_header_bytes: int = 65_536,
        max_body_bytes: int = 10_485_760,
    ) -> None:
        self.guard = ScopeGuard(allowlist, resolver)
        self._audit_sink = audit_sink
        self._connector: Connector = connector or default_connector
        self._clock = clock
        self._read_timeout = read_timeout
        self._max_header_bytes = max_header_bytes
        self._max_body_bytes = max_body_bytes
        self._buckets: dict[str, TokenBucket] = {}
        self._server: asyncio.Server | None = None
        self.bound_port: int | None = None

    def _bucket_for(self, target_id: str) -> TokenBucket:
        bucket = self._buckets.get(target_id)
        if bucket is None:
            entry = next(e for e in self.guard.allowlist.targets if e.id == target_id)
            bucket = TokenBucket(
                rate=entry.rate_limit.requests_per_second,
                capacity=entry.rate_limit.burst,
                clock=self._clock,
            )
            self._buckets[target_id] = bucket
        return bucket

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        self._server = await asyncio.start_server(self._handle_client, host, port)
        sockets: Any = self._server.sockets or []
        self.bound_port = int(sockets[0].getsockname()[1])
        return self.bound_port

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def serve_forever(self) -> None:
        if self._server is None:
            raise RuntimeError("proxy not started")
        async with self._server:
            await self._server.serve_forever()

    # ------------------------------------------------------------------ audit
    def _audit(
        self,
        *,
        decision: str,
        reason: str,
        method: str,
        target: CanonicalTarget | None,
        entry_id: str | None = None,
        resolved_ip: str | None = None,
        status: int | None = None,
        request_hash: str | None = None,
    ) -> None:
        event: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "event_type": "proxy_decision",
            "decision": decision,
            "reason": reason,
            "method": method,
            "target_id": entry_id,
            "host": target.host if target else None,
            "port": target.port if target else None,
            "path": target.path if target else None,
            "resolved_ip": resolved_ip,
            "status": status,
            "request_hash": request_hash,
        }
        try:
            self._audit_sink.record(event)
        except Exception as exc:
            logger.exception("audit sink write failed")
            raise AuditWriteError("audit sink write failed") from exc

    @staticmethod
    def _hash_request(method: str, target: CanonicalTarget | None, raw: str) -> str:
        basis = f"{method} {target.redacted_url if target else '<unparsed>'}"
        if target is None:
            basis = f"{method} {raw}"
        return hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:32]

    # ---------------------------------------------------------------- replies
    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        payload: dict[str, Any],
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        reason = _REASONS.get(status, "Error")
        head = [
            f"HTTP/1.1 {status} {reason}",
            "Content-Type: application/json",
            f"Content-Length: {len(body)}",
            "Connection: close",
        ]
        head.extend(f"{name}: {value}" for name, value in extra_headers)
        writer.write(("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body)
        await writer.drain()

    async def _deny(
        self,
        writer: asyncio.StreamWriter,
        violation: ScopeViolation,
        *,
        method: str,
        raw_target: str = "",
        target: CanonicalTarget | None = None,
        entry_id: str | None = None,
        resolved_ip: str | None = None,
        status: int | None = None,
    ) -> None:
        if status is None:
            status = 429 if violation.reason == "rate_limited" else 403
        extra: tuple[tuple[str, str], ...] = ()
        if status == 429:
            extra = (("Retry-After", "1"),)
        self._audit(
            decision="block",
            reason=violation.reason,
            method=method,
            target=target,
            entry_id=entry_id,
            resolved_ip=resolved_ip,
            status=status,
            request_hash=self._hash_request(method, target, raw_target),
        )
        with contextlib.suppress(ConnectionError, OSError):
            await self._send_json(writer, status, violation.to_dict(), extra)

    # ---------------------------------------------------------------- parsing
    async def _read_headers(self, reader: asyncio.StreamReader) -> list[tuple[str, str]]:
        headers: list[tuple[str, str]] = []
        total = 0
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=self._read_timeout)
            if not line:
                raise ConnectionError("EOF while reading headers")
            total += len(line)
            if total > self._max_header_bytes:
                raise ScopeViolation("headers_too_large", "headers exceed limit")
            if line in (b"\r\n", b"\n"):
                return headers
            text = line.decode("latin-1").rstrip("\r\n")
            if not text or text[0] in " \t" or ":" not in text:
                raise ScopeViolation("malformed_header", "malformed header line")
            name, value = text.split(":", 1)
            if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in name):
                raise ScopeViolation("malformed_header", "invalid header name")
            if any(ord(ch) < 0x20 and ch != "\t" or ord(ch) == 0x7F for ch in value):
                raise ScopeViolation("malformed_header", "invalid header value")
            headers.append((name, value.strip()))

    async def _read_body(
        self, reader: asyncio.StreamReader, headers: list[tuple[str, str]]
    ) -> bytes:
        lowered = [(name.lower(), value) for name, value in headers]
        if any(name == "transfer-encoding" for name, _ in lowered):
            raise ScopeViolation("chunked_not_supported", "Transfer-Encoding is not supported")
        values = [value for name, value in lowered if name == "content-length"]
        if not values:
            return b""
        if len(set(values)) != 1 or not _ASCII_DIGITS_RE.fullmatch(values[0]):
            raise ScopeViolation("malformed_header", "invalid Content-Length")
        length = int(values[0])
        if length > self._max_body_bytes:
            raise ScopeViolation("body_too_large", "request body exceeds limit")
        if length == 0:
            return b""
        try:
            body = await asyncio.wait_for(reader.readexactly(length), timeout=self._read_timeout)
        except asyncio.IncompleteReadError as exc:
            raise ConnectionError("EOF while reading body") from exc
        return body

    # --------------------------------------------------------------- handlers
    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        method = ""
        raw_target = ""
        try:
            try:
                request_line = await asyncio.wait_for(reader.readline(), timeout=self._read_timeout)
            except TimeoutError:
                return
            if not request_line:
                return
            if len(request_line) > 8192:
                self._audit(
                    decision="block",
                    reason="request_line_too_long",
                    method="",
                    target=None,
                    status=400,
                    request_hash=self._hash_request("", None, ""),
                )
                await self._send_json(writer, 400, {"error": "request_line_too_long"})
                return
            text = request_line.decode("latin-1").rstrip("\r\n")
            parts = text.split(" ")
            if len(parts) != 3 or parts[2] not in ("HTTP/1.1", "HTTP/1.0"):
                self._audit(
                    decision="block",
                    reason="malformed_request_line",
                    method="",
                    target=None,
                    status=400,
                    request_hash=self._hash_request("", None, text),
                )
                await self._send_json(writer, 400, {"error": "malformed_request_line"})
                return
            method, raw_target, _version = parts
            headers = await self._read_headers(reader)
            if method == "CONNECT":
                await self._handle_connect(reader, writer, raw_target)
            else:
                await self._handle_http(reader, writer, method, raw_target, headers)
        except AuditWriteError:
            # Fail closed: the allow/deny decision could not be audited, so the
            # request must not be forwarded; tell the client the proxy is unable
            # to serve it.
            logger.error("proxy request refused because the audit sink is unavailable")
            with contextlib.suppress(ConnectionError, OSError, RuntimeError):
                await self._send_json(writer, 503, {"error": "audit_unavailable"})
        except ScopeViolation as exc:
            status = 400 if exc.reason in {"malformed_header", "headers_too_large"} else 403
            await self._deny(writer, exc, method=method, raw_target=raw_target, status=status)
        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            pass
        except OSError as exc:
            # Socket errors from disconnected clients are expected; anything
            # else (e.g. a PermissionError from the audit sink) is logged.
            if not isinstance(exc, (BrokenPipeError, ConnectionResetError)):
                logger.warning("proxy socket error: %s", type(exc).__name__)
        except Exception:
            logger.exception("proxy internal error")
            with contextlib.suppress(ConnectionError, OSError, RuntimeError):
                await self._send_json(writer, 500, {"error": "proxy_error"})
        finally:
            with contextlib.suppress(ConnectionError, OSError, RuntimeError):
                writer.close()
                await writer.wait_closed()

    async def _handle_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        raw_target: str,
        headers: list[tuple[str, str]],
    ) -> None:
        entry_id: str | None = None
        target: CanonicalTarget | None = None
        pinned: str | None = None
        try:
            if not raw_target.lower().startswith(("http://", "https://")):
                raise ScopeViolation(
                    "absolute_form_required", "proxy requests need an absolute URL"
                )
            target = canonicalize_url(raw_target)
            entry, matched = self.guard.match(raw_target, method)
            target = matched
            entry_id = entry.id
            if target.scheme != "http":
                raise ScopeViolation("use_connect", "https requests must use CONNECT")
            resolved = self.guard.resolve(entry, target)
            pinned = resolved[0]
        except ScopeViolation as exc:
            await self._deny(
                writer,
                exc,
                method=method,
                raw_target=raw_target,
                target=target,
                entry_id=entry_id,
                status=400 if exc.reason == "absolute_form_required" else 403,
            )
            return

        if not self._bucket_for(entry.id).try_acquire():
            await self._deny(
                writer,
                ScopeViolation("rate_limited", f"rate limit exceeded for {entry.id}"),
                method=method,
                raw_target=raw_target,
                target=target,
                entry_id=entry_id,
                resolved_ip=pinned,
                status=429,
            )
            return

        try:
            body = await self._read_body(reader, headers)
        except ScopeViolation as exc:
            body_status = 413 if exc.reason == "body_too_large" else 400
            await self._deny(
                writer,
                exc,
                method=method,
                raw_target=raw_target,
                target=target,
                entry_id=entry_id,
                resolved_ip=pinned,
                status=body_status,
            )
            return

        lines = [f"{method} {target.origin_form} HTTP/1.1"]
        for name, value in headers:
            if name.lower() in _HOP_BY_HOP:
                continue
            lines.append(f"{name}: {value}")
        lines.append(f"Host: {target.host_header}")
        lines.append("Connection: close")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        request_hash = self._hash_request(method, target, raw_target)

        upstream_writer: asyncio.StreamWriter | None = None
        # Record the allow decision before any upstream bytes are sent: if the
        # audit sink is unwritable, no traffic reaches the target unaudited.
        self._audit(
            decision="allow",
            reason="forwarding",
            method=method,
            target=target,
            entry_id=entry_id,
            resolved_ip=pinned,
            status=None,
            request_hash=request_hash,
        )
        try:
            upstream_reader, upstream_writer = await self._connector(pinned, target.port)
            upstream_writer.write(head + body)
            await upstream_writer.drain()

            started = False
            status: int | None = None
            while True:
                chunk = await asyncio.wait_for(
                    upstream_reader.read(65_536), timeout=self._read_timeout
                )
                if not chunk:
                    break
                if status is None:
                    status = _parse_status(chunk)
                writer.write(chunk)
                await writer.drain()
                started = True
            self._audit(
                decision="allow",
                reason="ok",
                method=method,
                target=target,
                entry_id=entry_id,
                resolved_ip=pinned,
                status=status,
                request_hash=request_hash,
            )
            if not started:
                await self._send_json(writer, 502, {"error": "empty_upstream_response"})
        except (TimeoutError, ConnectionError, OSError):
            self._audit(
                decision="block",
                reason="upstream_error",
                method=method,
                target=target,
                entry_id=entry_id,
                resolved_ip=pinned,
                status=502,
                request_hash=request_hash,
            )
            with contextlib.suppress(ConnectionError, OSError):
                await self._send_json(writer, 502, {"error": "upstream_error"})
        finally:
            if upstream_writer is not None:
                with contextlib.suppress(ConnectionError, OSError, RuntimeError):
                    upstream_writer.close()
                    await upstream_writer.wait_closed()

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        authority: str,
    ) -> None:
        entry_id: str | None = None
        target: CanonicalTarget | None = None
        pinned: str | None = None
        try:
            parsed = canonicalize_connect_authority(authority)
            target = parsed
            raw_url = f"https://{parsed.host}:{parsed.port}/"
            entry, matched = self.guard.match(raw_url, "CONNECT")
            target = matched
            entry_id = entry.id
            resolved = self.guard.resolve(entry, target)
            pinned = resolved[0]
        except ScopeViolation as exc:
            await self._deny(
                writer,
                exc,
                method="CONNECT",
                raw_target=authority,
                target=target,
                entry_id=entry_id,
                status=403,
            )
            return

        if not self._bucket_for(entry.id).try_acquire():
            await self._deny(
                writer,
                ScopeViolation("rate_limited", f"rate limit exceeded for {entry.id}"),
                method="CONNECT",
                raw_target=authority,
                target=target,
                entry_id=entry_id,
                resolved_ip=pinned,
                status=429,
            )
            return

        # Record the allow decision before contacting the upstream: if the audit
        # sink is unwritable, no tunnel is opened.
        self._audit(
            decision="allow",
            reason="ok",
            method="CONNECT",
            target=target,
            entry_id=entry_id,
            resolved_ip=pinned,
            status=200,
            request_hash=self._hash_request("CONNECT", target, authority),
        )
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            upstream_reader, upstream_writer = await self._connector(pinned, target.port)
        except (OSError, TimeoutError):
            await self._deny(
                writer,
                ScopeViolation("upstream_error", "could not connect to pinned upstream"),
                method="CONNECT",
                raw_target=authority,
                target=target,
                entry_id=entry_id,
                resolved_ip=pinned,
                status=502,
            )
            return

        with contextlib.suppress(ConnectionError, OSError):
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()

        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    data = await src.read(65_536)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
            except (TimeoutError, ConnectionError, OSError):
                pass

        client_to_upstream = asyncio.create_task(pipe(reader, upstream_writer))
        upstream_to_client = asyncio.create_task(pipe(upstream_reader, writer))
        _done, pending = await asyncio.wait(
            {client_to_upstream, upstream_to_client}, return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        upstream_writer.close()
        with contextlib.suppress(ConnectionError, OSError, RuntimeError):
            await upstream_writer.wait_closed()


def _parse_status(chunk: bytes) -> int | None:
    first_line = chunk.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = first_line.split(" ")
    if len(parts) >= 2 and _ASCII_DIGITS_RE.fullmatch(parts[1]):
        return int(parts[1])
    return None
