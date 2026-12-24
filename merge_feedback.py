import csv
import sys
from pathlib import Path

DATA_DIR = Path("data")
BENIGN_FILE = DATA_DIR / "extra_benign.csv"
MALICIOUS_FILE = DATA_DIR / "extra_malicious.csv"


def refang(url: str) -> str:
    """Chuyển URL dạng defang (hxxps://a[.]b) về URL gốc để train."""
    return (
        url.strip()
        .replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
        .replace("[.]", ".")
    )


def load_existing(path: Path) -> set[str]:
    if not path.exists():
        return set()
    with path.open("r", encoding="utf-8", newline="") as f:
        return {row[0].strip() for row in csv.reader(f) if row and row[0].strip() != "url"}


def append_urls(path: Path, urls: list[str]) -> int:
    if not urls:
        return 0
    DATA_DIR.mkdir(exist_ok=True)
    existing = load_existing(path)
    new_urls = [u for u in dict.fromkeys(urls) if u not in existing]
    if not new_urls:
        return 0

    write_header = not path.exists() or path.stat().st_size == 0
    with path.open("a", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        if write_header:
            writer.writerow(["url"])
        for u in new_urls:
            writer.writerow([u])
    return len(new_urls)


def main():
    if len(sys.argv) < 2:
        print("Cách dùng: python merge_feedback.py <duong_dan_file_feedback.csv>")
        return

    fb_path = Path(sys.argv[1])
    if not fb_path.exists():
        print(f"Không tìm thấy file: {fb_path}")
        return

    benign, malicious = [], []
    with fb_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            url = refang(row.get("url", ""))
            label = (row.get("user_expected_label") or "").strip().lower()
            status = (row.get("status") or "").strip().lower()
            if not url or (status and status != "approved"):
                continue
            if "an toàn" in label or "benign" in label or "safe" in label:
                benign.append(url)
            elif "độc hại" in label or "phishing" in label or "malicious" in label:
                malicious.append(url)

    n_b = append_urls(BENIGN_FILE, benign)
    n_m = append_urls(MALICIOUS_FILE, malicious)
    print(f"Đã thêm: {n_b} URL sạch -> {BENIGN_FILE.name}, {n_m} URL độc hại -> {MALICIOUS_FILE.name}")


if __name__ == "__main__":
    main()
