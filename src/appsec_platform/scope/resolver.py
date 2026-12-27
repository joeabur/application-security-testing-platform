"""DNS resolution abstraction (injectable for tests)."""

from __future__ import annotations

import socket
from typing import Protocol


class Resolver(Protocol):
    def resolve(self, host: str) -> list[str]:
        """Return IP address strings for ``host``. May raise OSError."""
        ...


class SystemResolver:
    """Resolve using the host's configured DNS (Docker embedded DNS in the lab)."""

    def resolve(self, host: str) -> list[str]:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses: list[str] = []
        for info in infos:
            address = str(info[4][0])
            if address not in addresses:
                addresses.append(address)
        return addresses
