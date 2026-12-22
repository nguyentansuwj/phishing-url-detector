"""Đọc danh sách URL độc hại và tên miền phổ biến đã tải sẵn. Không gửi URL người dùng ra ngoài."""
import os
from pathlib import Path

INTEL_DIR = Path(os.getenv("INTEL_DIR", Path(__file__).resolve().parent / "intel"))
_cache = {}


def normalize(url: str) -> str:
    """Bỏ scheme, www, fragment; tên miền viết thường, giữ nguyên hoa/thường của đường dẫn."""
    s = url.strip().split("#", 1)[0]
    if "://" in s:
        s = s.split("://", 1)[1]
    host, sep, rest = s.partition("/")
    host = host.lower().removeprefix("www.")
    return (host + sep + rest).rstrip("/")


def _load(name: str, convert) -> set:
    path = INTEL_DIR / name
    try:
        mtime = path.stat().st_mtime_ns
    except OSError:
        return set()
    key = str(path)
    if key not in _cache or _cache[key][0] != mtime:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        _cache[key] = (mtime, {convert(x) for x in lines if x.strip()})
    return _cache[key][1]


def is_known_malicious(url: str) -> bool:
    return normalize(url) in _load("threat_urls.txt", normalize)


def is_popular(domain: str) -> bool:
    return domain in _load("popular_domains.txt", lambda x: x.strip().lower())
