"""Scope enforcement errors."""

from __future__ import annotations


class ScopeViolation(Exception):
    """Raised when a target request is not permitted by the allowlist.

    ``reason`` is a stable machine-readable code; ``detail`` is short human text
    and never contains credentials.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail or reason
        super().__init__(f"{reason}: {self.detail}")

    def to_dict(self) -> dict[str, str]:
        return {"error": "scope_denied", "reason": self.reason, "detail": self.detail}
