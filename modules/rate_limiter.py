from __future__ import annotations

import asyncio
import random
import time
from typing import Iterable


class AsyncRateLimiter:
    """Token-bucket style asynchronous rate limiter."""

    def __init__(self, rate_per_second: float) -> None:
        self.rate = max(rate_per_second, 0.1)
        self.interval = 1.0 / self.rate
        self._lock = asyncio.Lock()
        self._last_call = 0.0

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait_for = (self._last_call + self.interval) - now
            if wait_for > 0:
                await asyncio.sleep(wait_for)
            self._last_call = time.monotonic()


class HeaderRotator:
    """Provides request headers with User-Agent rotation and custom headers."""

    def __init__(
        self,
        user_agents: Iterable[str] | None = None,
        custom_headers: dict[str, str] | None = None,
    ) -> None:
        agents = list(user_agents) if user_agents else [
            "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
        ]
        self.user_agents = agents
        self.custom_headers = custom_headers or {}

    def build_headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "User-Agent": random.choice(self.user_agents),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }
        headers.update(self.custom_headers)
        if extra:
            headers.update(extra)
        return headers
