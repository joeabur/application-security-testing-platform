"""API token generation and Argon2id hashing.

Token format: ``ast_<public_id>_<secret>``

``public_id`` is a random 16-hex-character lookup key stored in ``api_tokens.id``.
The full token is stored only as an Argon2id hash. The token value is shown
once at creation time and cannot be recovered.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Explicit Argon2id parameters (type defaults to Argon2id in argon2-cffi).
_HASHER = PasswordHasher(time_cost=2, memory_cost=19_456, parallelism=1)

_TOKEN_PREFIX = "ast_"  # noqa: S105 - public token prefix, not a secret
VALID_SCOPES = frozenset({"jobs:read", "jobs:write", "reports:read"})


@dataclass(frozen=True)
class IssuedToken:
    token_id: str
    token: str
    token_hash: str


def hash_token(token: str) -> str:
    return _HASHER.hash(token)


def verify_token(token_hash: str, token: str) -> bool:
    try:
        return _HASHER.verify(token_hash, token)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def parse_token_id(token: str) -> str | None:
    """Extract the public lookup id from a token, or None if malformed."""
    if not token.startswith(_TOKEN_PREFIX):
        return None
    rest = token[len(_TOKEN_PREFIX) :]
    public_id, sep, secret = rest.partition("_")
    if not sep or len(public_id) != 16 or len(secret) < 32:
        return None
    if any(ch not in "0123456789abcdef" for ch in public_id):
        return None
    allowed_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    if any(ch not in allowed_chars for ch in secret):
        return None
    return public_id


def issue_token() -> IssuedToken:
    token_id = secrets.token_hex(8)
    secret = secrets.token_urlsafe(32)
    token = f"{_TOKEN_PREFIX}{token_id}_{secret}"
    return IssuedToken(token_id=token_id, token=token, token_hash=hash_token(token))


def validate_scopes(scopes: list[str]) -> list[str]:
    if not scopes:
        raise ValueError("at least one scope is required")
    unknown = sorted(set(scopes) - VALID_SCOPES)
    if unknown:
        raise ValueError(f"unknown scopes: {unknown}")
    # Preserve order, drop duplicates.
    return list(dict.fromkeys(scopes))
