"""Run the allowlisting egress proxy as a standalone process.

    python -m appsec_platform.proxy --allowlist config/allowlist.yaml \
        --host 0.0.0.0 --port 8080 --audit-log /var/log/appsec/proxy-audit.jsonl
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging

from appsec_platform.proxy.audit import JsonlAuditSink
from appsec_platform.proxy.proxy import EgressProxy
from appsec_platform.scope.models import load_allowlist


async def _run(allowlist_path: str, host: str, port: int, audit_log: str) -> None:
    allowlist = load_allowlist(allowlist_path)
    proxy = EgressProxy(allowlist, JsonlAuditSink(audit_log))
    bound = await proxy.start(host, port)
    print(f"egress proxy listening on {host}:{bound}", flush=True)
    try:
        await proxy.serve_forever()
    finally:
        await proxy.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Allowlisting egress proxy")
    parser.add_argument("--allowlist", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--audit-log", default="/var/log/appsec/proxy-audit.jsonl")
    return parser


def main() -> None:
    args = _build_parser().parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_run(args.allowlist, args.host, args.port, args.audit_log))


if __name__ == "__main__":
    main()
