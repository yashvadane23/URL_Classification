import json
import threading
import time
from typing import Any, Dict, Optional
import redis

from app.core.config import get_settings

settings = get_settings()


class CacheManager:
    """
    Redis-backed cache with automatic in-memory LRU/TTL fallback for local
    development when a Redis daemon is unavailable. Never fakes Redis health.
    """

    def __init__(self) -> None:
        self._client: Optional[redis.Redis] = None
        self._local_cache: Dict[str, tuple[float, str]] = {}
        self._lock = threading.Lock()
        self._last_redis_error: Optional[str] = None
        self._last_probe_ts: float = 0.0
        self._connect()

    def _connect(self) -> None:
        self._last_probe_ts = time.monotonic()
        try:
            client = redis.Redis.from_url(
                settings.REDIS_URL,
                decode_responses=True,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
            )
            client.ping()
            self._client = client
            self._last_redis_error = None
        except Exception as exc:
            self._client = None
            self._last_redis_error = str(exc)

    @property
    def redis_connected(self) -> bool:
        if self._client is None:
            return False
        try:
            self._client.ping()
            return True
        except Exception as exc:
            self._last_redis_error = str(exc)
            self._client = None
            return False

    def health(self) -> Dict[str, Any]:
        # Rate-limit reconnect probes to once every 15s when Redis is offline
        if self._client is None and (time.monotonic() - self._last_probe_ts) > 15.0:
            self._connect()
        if self.redis_connected and self._client is not None:
            try:
                info = self._client.info(section="memory")
                return {
                    "status": "healthy",
                    "connected": True,
                    "mode": "redis",
                    "used_memory_human": info.get("used_memory_human", "unknown"),
                    "local_fallback_keys": len(self._local_cache),
                }
            except Exception as exc:
                self._last_redis_error = str(exc)
        return {
            "status": "degraded",
            "connected": False,
            "mode": "in-memory-fallback",
            "error": self._last_redis_error or "Redis unavailable",
            "local_fallback_keys": len(self._local_cache),
        }

    def get_json(self, key: str) -> Optional[Any]:
        if self._client is not None:
            try:
                raw = self._client.get(key)
                if raw is not None:
                    return json.loads(raw)
            except Exception:
                pass

        with self._lock:
            entry = self._local_cache.get(key)
            if not entry:
                return None
            expires_at, raw = entry
            if time.monotonic() > expires_at:
                del self._local_cache[key]
                return None
            return json.loads(raw)

    def set_json(self, key: str, value: Any, ttl_seconds: int = 3600) -> None:
        raw = json.dumps(value, default=str)
        if self._client is not None:
            try:
                self._client.setex(key, ttl_seconds, raw)
            except Exception:
                pass

        with self._lock:
            if len(self._local_cache) > 10000:
                # Evict expired or oldest entries
                now = time.monotonic()
                expired = [k for k, (exp, _) in self._local_cache.items() if exp <= now]
                for k in expired[:2000]:
                    del self._local_cache[k]
                if len(self._local_cache) > 9500:
                    for k in list(self._local_cache.keys())[:1000]:
                        del self._local_cache[k]
            self._local_cache[key] = (time.monotonic() + ttl_seconds, raw)

    def delete(self, key: str) -> None:
        if self._client is not None:
            try:
                self._client.delete(key)
            except Exception:
                pass
        with self._lock:
            self._local_cache.pop(key, None)

    def flush_prefix(self, prefix: str) -> int:
        removed = 0
        if self._client is not None:
            try:
                keys = list(self._client.scan_iter(match=f"{prefix}*", count=500))
                if keys:
                    removed += self._client.delete(*keys)
            except Exception:
                pass
        with self._lock:
            matching = [k for k in self._local_cache if k.startswith(prefix)]
            for k in matching:
                del self._local_cache[k]
                removed += 1
        return removed

    def incr_window(self, key: str, window_seconds: int) -> int:
        if self._client is not None:
            try:
                pipe = self._client.pipeline()
                pipe.incr(key)
                pipe.expire(key, window_seconds)
                count, _ = pipe.execute()
                return int(count)
            except Exception:
                pass

        now = time.monotonic()
        with self._lock:
            entry = self._local_cache.get(key)
            if not entry or now > entry[0]:
                self._local_cache[key] = (now + window_seconds, "1")
                return 1
            count = int(entry[1]) + 1
            self._local_cache[key] = (entry[0], str(count))
            return count


cache_manager = CacheManager()
