import hashlib
import threading
import time
from collections import OrderedDict


class EdgeCache:
    """Thread-safe LRU edge cache with per-session partitioning."""

    def __init__(self, ttl_seconds: int = 120, max_entries: int = 1024):
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._entries: OrderedDict[tuple[str, ...], tuple[float, dict]] = OrderedDict()
        self._lock = threading.RLock()

    @staticmethod
    def key_digest(key: tuple[str, ...]) -> str:
        raw = "|".join(key).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:16]

    def get(self, key: tuple[str, ...]) -> dict | None:
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            expires_at, payload = entry
            if now >= expires_at:
                del self._entries[key]
                return None
            self._entries.move_to_end(key)
            return dict(payload)

    def put(self, key: tuple[str, ...], payload: dict, ttl: int | None = None) -> None:
        duration = self.ttl_seconds if ttl is None else ttl
        with self._lock:
            self._entries[key] = (time.monotonic() + duration, dict(payload))
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)

    def delete(self, key: tuple[str, ...]) -> None:
        with self._lock:
            self._entries.pop(key, None)

    def size(self) -> int:
        now = time.monotonic()
        with self._lock:
            expired = [k for k, (exp, _) in self._entries.items() if now >= exp]
            for k in expired:
                del self._entries[k]
            return len(self._entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
