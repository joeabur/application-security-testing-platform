"""Owned fixture target used only by scope-bypass lab tests.

Runs on the internal lab-net. It is reachable only through the egress proxy.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    server_version = "scope-fixture"

    def version_string(self) -> str:
        """No version numbers, so the passive ZAP clean fixture reports no alerts."""
        return self.server_version

    def _send(
        self, status: int, payload: dict[str, object], headers: dict[str, str] | None = None
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/ok":
            self._send(200, {"ok": True, "path": self.path})
        elif path == "/redirect":
            self._send(302, {"redirect": True}, {"Location": "http://evil.example/secret"})
        elif path == "/redirect-to-target-port":
            self._send(
                302,
                {"redirect": True},
                {"Location": "http://test-target:9999/ok"},
            )
        elif path == "/redirect-to-metadata":
            self._send(
                302,
                {"redirect": True},
                {"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        elif path == "/redirect-to-localhost":
            self._send(
                302,
                {"redirect": True},
                {"Location": "http://localhost:8000/ok"},
            )
        elif path == "/redirect-to-ip-encoding":
            self._send(
                302,
                {"redirect": True},
                {"Location": "http://2130706433:8000/ok"},
            )
        elif path == "/admin":
            self._send(200, {"admin": True})
        else:
            self._send(404, {"error": "not_found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        path = self.path.split("?", 1)[0]
        if path == "/echo":
            self._send(200, {"method": "POST", "path": self.path, "length": len(body)})
        else:
            self._send(404, {"error": "not_found", "path": path})

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()  # noqa: S104
