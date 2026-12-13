"""Redis access with graceful degradation.

Redis provides verdict caching, rate limiting and cross-process generation
counters. If Redis is unavailable the API keeps working: caching is skipped,
rate limiting falls back to a per-process limiter, and readiness reports
"degraded".
"""

from __future__ import annotations

import json
import logging
import threading
import time
from functools import lru_cache

import redis

from .config import get_settings

log = logging.getLogger("phishguard.redis")


class RedisFacade:
    def __init__(self, url: str) -> None:
        self._client = redis.Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5, decode_responses=True)
        self._local_lock = threading.Lock()
        self._local_counters: dict[str, tuple[int, float]] = {}
        self._local_gen: dict[str, int] = {}
        self._down_until = 0.0

    def _available(self) -> bool:
        return time.monotonic() >= self._down_until

    def _mark_down(self, exc: Exception) -> None:
        log.warning("redis unavailable: %s", exc.__class__.__name__)
        self._down_until = time.monotonic() + 5

    def ping(self) -> bool:
        try:
            return bool(self._client.ping())
        except redis.RedisError as exc:
            self._mark_down(exc)
            return False

    def get_json(self, key: str):
        if not self._available():
            return None
        try:
            raw = self._client.get(key)
        except redis.RedisError as exc:
            self._mark_down(exc)
            return None
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None

    def set_json(self, key: str, value, ttl: int) -> None:
        if not self._available() or ttl <= 0:
            return
        try:
            self._client.set(key, json.dumps(value, separators=(",", ":")), ex=ttl)
        except redis.RedisError as exc:
            self._mark_down(exc)

    def generation(self, name: str) -> int:
        if self._available():
            try:
                v = self._client.get(f"pg:gen:{name}")
                return int(v or 0)
            except redis.RedisError as exc:
                self._mark_down(exc)
        return self._local_gen.get(name, 0)

    def bump_generation(self, name: str) -> int:
        with self._local_lock:
            self._local_gen[name] = self._local_gen.get(name, 0) + 1
        if self._available():
            try:
                return int(self._client.incr(f"pg:gen:{name}"))
            except redis.RedisError as exc:
                self._mark_down(exc)
        return self._local_gen[name]

    def hit(self, key: str, window_seconds: int) -> int:
        """Increment a fixed-window counter and return the current count."""
        bucket = int(time.time() // window_seconds)
        full = f"pg:rl:{key}:{bucket}"
        if self._available():
            try:
                pipe = self._client.pipeline()
                pipe.incr(full)
                pipe.expire(full, window_seconds + 1)
                count, _ = pipe.execute()
                return int(count)
            except redis.RedisError as exc:
                self._mark_down(exc)
        with self._local_lock:
            count, _exp = self._local_counters.get(full, (0, 0.0))
            count += 1
            self._local_counters[full] = (count, time.time() + window_seconds)
            if len(self._local_counters) > 10000:
                now = time.time()
                self._local_counters = {k: v for k, v in self._local_counters.items() if v[1] > now}
            return count

    def acquire_lock(self, name: str, ttl: int) -> bool:
        if not self._available():
            return True
        try:
            return bool(self._client.set(f"pg:lock:{name}", "1", nx=True, ex=ttl))
        except redis.RedisError as exc:
            self._mark_down(exc)
            return True

    def release_lock(self, name: str) -> None:
        if not self._available():
            return
        try:
            self._client.delete(f"pg:lock:{name}")
        except redis.RedisError as exc:
            self._mark_down(exc)

    def flush_prefix(self, prefix: str) -> None:
        if not self._available():
            return
        try:
            for key in self._client.scan_iter(f"{prefix}*", count=500):
                self._client.delete(key)
        except redis.RedisError as exc:
            self._mark_down(exc)


@lru_cache(maxsize=1)
def get_redis() -> RedisFacade:
    return RedisFacade(get_settings().redis_url)
