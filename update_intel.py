"""Tải danh sách mới vào intel/. Chạy định kỳ bằng cron.

URLhaus: cần URLHAUS_AUTH_KEY (https://auth.abuse.ch).
OpenPhish Community: CHỈ cho mục đích phi thương mại, bật bằng OPENPHISH_NONCOMMERCIAL=1.
"""
import io
import os
import zipfile
from urllib.request import Request, urlopen

from intel import INTEL_DIR

TOP_N = 100_000


def get(url: str) -> bytes:
    return urlopen(Request(url, headers={"User-Agent": "phishing-url-detector"}), timeout=120).read()


def save(name: str, lines) -> None:
    lines = sorted(set(lines))
    if not lines:
        raise ValueError("danh sách rỗng, giữ file cũ")
    tmp = INTEL_DIR / (name + ".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp.replace(INTEL_DIR / name)
    print(f"{name}: {len(lines):,} dòng")


def url_lines(data: bytes):
    return [x.strip() for x in data.decode("utf-8", "ignore").splitlines() if x.startswith("http")]


def main() -> int:
    INTEL_DIR.mkdir(exist_ok=True)
    failed = 0
    sources = {}
    key = os.getenv("URLHAUS_AUTH_KEY")
    if key:
        sources["urlhaus"] = f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
    if os.getenv("OPENPHISH_NONCOMMERCIAL") == "1":
        sources["openphish"] = "https://openphish.com/feed.txt"
    # Mỗi nguồn một file: nguồn nào lỗi thì giữ bản cũ của nguồn đó
    for name, url in sources.items():
        try:
            data = get(url)
            if name == "urlhaus":
                import csv
                rows = csv.reader(x for x in data.decode("utf-8", "ignore").splitlines() if not x.startswith("#"))
                lines = [r[2] for r in rows if len(r) > 2 and r[2].startswith("http")]
            else:
                lines = url_lines(data)
            save(f"feed_{name}.txt", lines)
        except Exception as e:  # không in URL vì có chứa khóa
            failed += 1
            print(f"LỖI {name}: {type(e).__name__}")
    merged = []
    for f in INTEL_DIR.glob("feed_*.txt"):
        merged += f.read_text(encoding="utf-8").splitlines()
    if merged:
        save("threat_urls.txt", merged)
    else:
        print("Chưa bật nguồn URL độc hại nào.")
    try:
        with zipfile.ZipFile(io.BytesIO(get("https://tranco-list.eu/top-1m.csv.zip"))) as zf:
            rows = zf.read(zf.namelist()[0]).decode().splitlines()[:TOP_N]
        save("popular_domains.txt", [r.split(",", 1)[1].strip().lower() for r in rows])
    except Exception as e:
        failed += 1
        print(f"LỖI tranco: {type(e).__name__}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
