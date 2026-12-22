from urllib.parse import urlsplit


def redact_url(url: str) -> str:
    """Bỏ user:password, query và fragment trước khi lưu."""
    s = str(url).replace("\x00", "").strip()
    if s.lower().startswith(("data:", "javascript:")):
        return s.split(":", 1)[0] + ":[đã ẩn]"
    s = s.split("#", 1)[0].split("?", 1)[0]
    try:
        p = urlsplit(s if "://" in s else "//" + s)
    except ValueError:
        return "[URL không hợp lệ]"
    netloc = p.netloc.rsplit("@", 1)[-1]
    return (p.scheme + "://" if p.scheme else "") + netloc + p.path
