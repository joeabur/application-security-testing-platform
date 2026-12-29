"""In-memory per-token, per-target and invalid-attempt token-bucket rate limits.

Buckets live in the API process only; a restart resets them. This is documented
as a v1 limitation for the single-process lab deployment. Bucket maps are
bounded LRU caches so attacker-chosen keys cannot grow memory without limit.
"""

from __future__ import annotations

import math
import time
from collections import OrderedDict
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
        max_buckets: int = 4096,
    ) -> None:
        if max_buckets <= 0:
            raise ValueError("max_buckets must be positive")
        self._token_rate = token_rate
        self._token_burst = token_burst
        self._target_rate = target_rate
        self._target_burst = target_burst
        self._max_buckets = max_buckets
        self._clock = clock
        self._token_buckets: OrderedDict[str, TokenBucket] = OrderedDict()
        self._target_buckets: OrderedDict[str, TokenBucket] = OrderedDict()
        self._invalid_buckets: OrderedDict[str, TokenBucket] = OrderedDict()

    def _check(
        self,
        buckets: OrderedDict[str, TokenBucket],
        key: str,
        rate: float,
        burst: int,
    ) -> float | None:
        """Return None when allowed, otherwise Retry-After seconds (>= 1)."""
        bucket = buckets.get(key)
        if bucket is None:
            while len(buckets) >= self._max_buckets:
                buckets.popitem(last=False)
            bucket = TokenBucket(rate=rate, capacity=burst, clock=self._clock)
            buckets[key] = bucket
        else:
            buckets.move_to_end(key)
        if bucket.try_acquire():
            return None
        return max(1.0, math.ceil((1.0 - bucket.tokens) / rate))

    def check_token(self, token_id: str) -> float | None:
        return self._check(self._token_buckets, token_id, self._token_rate, self._token_burst)

    def check_target(self, target_id: str) -> float | None:
        return self._check(self._target_buckets, target_id, self._target_rate, self._target_burst)

    def check_invalid(self, client_key: str) -> float | None:
        return self._check(self._invalid_buckets, client_key, self._token_rate, self._token_burst)
