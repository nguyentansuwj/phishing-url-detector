"""Giới hạn tần suất trong bộ nhớ (đủ cho 1 tiến trình; nhiều máy chủ thì dùng Redis)."""
import time
from collections import defaultdict, deque
from threading import Lock

_hits = defaultdict(deque)
_lock = Lock()


def _recent(key: str, window: int) -> deque:
    q = _hits[key]
    while q and q[0] <= time.monotonic() - window:
        q.popleft()
    return q


def blocked(key: str, limit: int, window: int) -> bool:
    with _lock:
        return len(_recent(key, window)) >= limit


def record(key: str) -> None:
    with _lock:
        _hits[key].append(time.monotonic())


def allow(key: str, limit: int, window: int) -> bool:
    with _lock:
        q = _recent(key, window)
        if len(q) >= limit:
            return False
        q.append(time.monotonic())
        return True


def reset() -> None:
    with _lock:
        _hits.clear()
