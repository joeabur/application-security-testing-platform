"""Helpers shared by PostgreSQL integration tests."""

from __future__ import annotations

from appsec_platform.core.security import IssuedToken

# Complete write token used by most tests.
ALL_SCOPES = ("jobs:read", "jobs:write", "reports:read")


def auth_header(issued: IssuedToken) -> dict[str, str]:
    return {"Authorization": f"Bearer {issued.token}"}
