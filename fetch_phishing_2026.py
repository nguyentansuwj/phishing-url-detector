import urllib.request
import pandas as pd

MAX_ADD = 20000

FEEDS = [
    ("OpenPhish Community", "https://openphish.com/feed.txt"),
    ("Phishing.Database (main)", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/main/phishing-links-ACTIVE.txt"),
    ("mitchellkrogza Phishing (alt)", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt"),
    ("PhishStats / JPCERT fallback", "https://raw.githubusercontent.com/stamparm/blackbook/master/blackbook.txt"),
]

def normalize_key(url: str) -> str:
    u = str(url).strip().lower()
    if u.startswith("http://"):
        u = u[7:]
    elif u.startswith("https://"):
        u = u[8:]
    if u.startswith("www."):
        u = u[4:]
    return u.rstrip("/")

urls_new = []
for name, url_feed in FEEDS:
    try:
        print(f"Thu tai {name}...")
        req = urllib.request.Request(url_feed, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw_text = resp.read().decode("utf-8", errors="ignore")
        lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip() and not ln.startswith("#")]
        # Neu la danh sach URL co http thi lay thang, neu la domain thuan thi them https://
        parsed = [ln if ln.startswith("http") else f"https://{ln}" for ln in lines]
        print(f"   -> THANH CONG: Lay duoc {len(parsed):,} muc tu {name}")
        urls_new.extend(parsed)
        if len(urls_new) >= MAX_ADD:
            break
    except Exception as e:
        print(f"   -> Bo qua ({e})")

if not urls_new:
    print("Khong tai duoc feed nao. Kiem tra ket noi mang hoac dung intel/feed_openphish.txt san co.")
    raise SystemExit(1)

# Loc trung tuyet doi voi holdout_2026.csv
holdout_keys = set()
try:
    df_ho = pd.read_csv("data/holdout_2026.csv")
    holdout_keys = {normalize_key(u) for u in df_ho["url"].dropna()}
except FileNotFoundError:
    pass

df_base = pd.read_csv("data/extra_malicious.csv")
base_keys = {normalize_key(u) for u in df_base["url"].dropna()}

added = []
for u in urls_new:
    k = normalize_key(u)
    if k not in base_keys and k not in holdout_keys:
        base_keys.add(k)
        added.append({"url": u, "type": "phishing"})
        if len(added) >= MAX_ADD:
            break

if added:
    df_merged = pd.concat([df_base, pd.DataFrame(added)], ignore_index=True)
    df_merged.to_csv("data/extra_malicious.csv", index=False)
    print(f"Da them {len(added):,} URL moi -> Tong extra_malicious.csv: {len(df_merged):,}")
else:
    print("Khong co URL moi can them (tat ca deu da co trong extra_malicious.csv hoac holdout_2026.csv).")
