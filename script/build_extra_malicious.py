"""Thu thập URL lừa đảo mới. Chỉ tải DANH SÁCH, không truy cập link lừa đảo."""
import hashlib
import random
import re
from collections import Counter
from pathlib import Path
from urllib.request import Request, urlopen

import pandas as pd

from features import BRANDS, strip_scheme_and_www
from train import extract_domain_group

DATA = Path(__file__).resolve().parent.parent / "data"
FEEDS = [
    "https://openphish.com/feed.txt",
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
]
# File bạn tự thêm, mỗi dòng một URL (chấp nhận dạng hxxp và [.])
LOCAL_FILES = ["vn_phishing.txt", "openphish.txt", "urlhaus.txt"]
VN_KEYWORDS = ("vietcombank", "vcb", "techcombank", "bidv", "agribank", "mbbank", "vpbank",
               "sacombank", "zalo", "momo", "shopee", "tiki", "lazada", "viettel", "vnpt",
               "vneid", "dichvucong", ".vn/")
MAX_SAMPLE = 40_000   # số URL quốc tế lấy mẫu, tránh làm lệch dữ liệu
MAX_PER_HOST = 5      # tránh một chiến dịch chiếm quá nhiều
OFFICIAL = set().union(*BRANDS.values())


def clean(line):
    u = re.sub(r"(?i)hxxp", "http", line.strip()).replace("[.]", ".")
    return u if u and not u.startswith("#") and " " not in u and "." in u else None


def main():
    DATA.mkdir(exist_ok=True)
    local, remote = set(), set()
    for name in LOCAL_FILES:
        path = DATA / name
        if path.exists():
            local |= {clean(x) for x in path.read_text(encoding="utf-8", errors="ignore").splitlines()}
    out = DATA / "extra_malicious.csv"
    for feed in FEEDS:
        try:
            req = Request(feed, headers={"User-Agent": "Mozilla/5.0"})
            text = urlopen(req, timeout=120).read().decode("utf-8", errors="ignore")
            got = {clean(x) for x in text.splitlines() if x.startswith("http")}
            remote |= got
            print(f"{len(got):,} URL từ {feed}")
        except Exception as e:
            print(f"Bỏ qua {feed}: {e}")
    local.discard(None)
    remote.discard(None)
    remote -= local

    vn = sorted(u for u in remote if any(k in u.lower() for k in VN_KEYWORDS))
    other = sorted(remote - set(vn))
    random.seed(42)
    random.shuffle(other)
    candidates = sorted(local) + vn + other[: MAX_SAMPLE * 2]

    main_csv = DATA / "malicious_phish.csv"
    known = set()
    if main_csv.exists():
        known = {extract_domain_group(u) for u in pd.read_csv(main_csv)["url"]}

    train, holdout, per_host, seen = [], [], Counter(), set()
    n_other = 0
    vn_set = set(vn)
    for u in candidates:
        key = strip_scheme_and_www(u)
        host = re.split(r"[/?#]", key, maxsplit=1)[0].lower()
        if not key or key in seen or key.lower() in OFFICIAL or per_host[host] >= MAX_PER_HOST:
            continue
        is_other = u not in local and u not in vn_set
        if is_other and n_other >= MAX_SAMPLE:
            continue
        seen.add(key)
        per_host[host] += 1
        n_other += is_other
        domain = extract_domain_group(u)
        # Khoảng 10% tên miền được để riêng, không bao giờ đưa vào train
        if int(hashlib.md5(domain.encode()).hexdigest(), 16) % 10 == 0:
            if domain not in known:
                holdout.append(u)
        else:
            train.append(u)

    if not train:
        raise SystemExit("Không thu được URL nào. Giữ nguyên file cũ.")
    pd.DataFrame({"url": train, "type": "phishing"}).to_csv(out, index=False)
    pd.DataFrame({"url": holdout}).to_csv(DATA / "holdout_new.csv", index=False)
    print(f"Train: {len(train):,} | Giữ riêng để kiểm tra: {len(holdout):,} | Liên quan VN: {len(vn):,}")


if __name__ == "__main__":
    main()