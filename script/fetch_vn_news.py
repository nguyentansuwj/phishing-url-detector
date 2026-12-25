import re
import urllib.request
from pathlib import Path
import pandas as pd

RSS_FEEDS = [
    "https://vnexpress.net/rss/tin-moi-nhat.rss",
    "https://vnexpress.net/rss/thoi-su.rss",
    "https://vnexpress.net/rss/kinh-doanh.rss",
    "https://tuoitre.vn/rss/tin-moi-nhat.rss",
    "https://tuoitre.vn/rss/thoi-su.rss",
    "https://dantri.com.vn/rss/home.rss",
    "https://dantri.com.vn/rss/xa-hoi.rss",
    "https://dantri.com.vn/rss/the-gioi.rss",
]

OUT_PATH = Path(__file__).resolve().parent.parent / "data" / "extra_benign.csv"
OUT_PATH.parent.mkdir(exist_ok=True)
urls = set()

for feed in RSS_FEEDS:
    try:
        req = urllib.request.Request(feed, headers={"User-Agent": "Mozilla/5.0"})
        xml = urllib.request.urlopen(req, timeout=10).read().decode("utf-8", errors="ignore")
        links = re.findall(r"<link>(https?://[^<\s]+)</link>", xml)
        urls.update(links)
    except Exception as e:
        print(f"Bỏ qua {feed}: {e}")

new_df = pd.DataFrame({"url": sorted(urls), "type": "benign"})
if OUT_PATH.exists():
    old_df = pd.read_csv(OUT_PATH)
    combined = pd.concat([old_df, new_df], ignore_index=True).drop_duplicates(subset=["url"])
else:
    combined = new_df

combined.to_csv(OUT_PATH, index=False)
print(f"Đã thêm {len(new_df):,} URL bài báo Việt Nam. Tổng extra_benign.csv: {len(combined):,}")