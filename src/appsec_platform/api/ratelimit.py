"""In-memory per-token and per-target token-bucket rate limits for the API.

Buckets live in the API process only; a restart resets them. This is documented
as a v1 limitation for the single-process lab deployment.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable

from appsec_platform.proxy.ratelimit import TokenBucket


class ApiRateLimiter:
    def __init__(
        self,
        *,
        token_rate: float,
        token_burst: int,
        target_rate: float,
        target_burst: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._token_rate = token_rate
        self._token_burst = token_burst
        self._target_rate = target_rate
        self._target_burst = target_burst
        self._clock = clock
        self._token_buckets: dict[str, TokenBucket] = {}
        self._target_buckets: dict[str, TokenBucket] = {}

    def _check(
        self, buckets: dict[str, TokenBucket], key: str, rate: float, burst: int
    ) -> float | None:
        """Return None when allowed, otherwise Retry-After seconds (>= 1)."""
        bucket = buckets.get(key)
        if bucket is None:
            bucket = TokenBucket(rate=rate, capacity=burst, clock=self._clock)
            buckets[key] = bucket
        if bucket.try_acquire():
            return None
        return max(1.0, math.ceil((1.0 - bucket.tokens) / rate))

    def check_token(self, token_id: str) -> float | None:
        return self._check(self._token_buckets, token_id, self._token_rate, self._token_burst)

    def check_target(self, target_id: str) -> float | None:
        return self._check(self._target_buckets, target_id, self._target_rate, self._target_burst)
