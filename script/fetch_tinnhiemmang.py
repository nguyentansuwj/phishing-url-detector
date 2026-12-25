import csv
import re
import time
from pathlib import Path

import requests
from bs4 import BeautifulSoup

# --- CẤU HÌNH CHUNG ---
# URL trang danh sách website lừa đảo (có thể thay bằng URL đã lọc sẵn trên trình duyệt)
BASE_URL = "https://tinnhiemmang.vn/website-lua-dao"

# File CSV lưu kết quả đầu ra
OUT_FILE = Path("data/tinnhiemmang_malicious.csv")

# Giả lập trình duyệt thật để server không chặn request
HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )
}

# Biểu thức chính quy (Regex) bắt các chuỗi có định dạng tên miền
# Ví dụ: tiktokshopseller-vn.com, vtp-vandon.online, dvc.bcavn.cc
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b",
    re.IGNORECASE,
)

# Danh sách tên miền hệ thống / mạng xã hội cần loại bỏ để tránh dính rác
IGNORE_DOMAINS = {
    "tinnhiemmang.vn",
    "ncsc.gov.vn",
    "gov.vn",
    "facebook.com",
    "google.com",
    "youtube.com",
    "zalo.me",
    "tiktok.com",
    "instagram.com",
    "googletagmanager.com",
    "google-analytics.com",
}


def load_existing(path: Path) -> set[str]:
    """Đọc các URL đã có sẵn trong file CSV để chống ghi trùng."""
    if not path.exists():
        return set()
    with path.open("r", encoding="utf-8", newline="") as f:
        return {
            row[0].strip()
            for row in csv.reader(f)
            if row and row[0].strip() != "url"
        }


def extract_domains(html: str) -> set[str]:
    """Bóc tách và lọc sạch danh sách tên miền độc hại từ mã HTML của 1 trang."""
    soup = BeautifulSoup(html, "html.parser")

    # Loại bỏ các thẻ không chứa dữ liệu danh sách (code JS/CSS, thanh điều hướng, chân trang)
    for tag in soup(["script", "style", "noscript", "header", "footer", "nav"]):
        tag.decompose()

    # Lấy toàn bộ văn bản còn lại của trang, tách nhau bằng dấu xuống dòng
    text = soup.get_text("\n", strip=True)
    found = set()

    for m in DOMAIN_RE.findall(text):
        dom = m.lower().strip(".")

        # Bỏ qua tên miền hệ thống / subdomain của tinnhiemmang.vn
        if dom in IGNORE_DOMAINS or dom.endswith(".tinnhiemmang.vn"):
            continue

        # Bỏ qua các chuỗi bị bắt nhầm là tên file ảnh/tài liệu/code
        if dom.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js", ".pdf", ".webp")):
            continue

        # Chuẩn hóa thêm tiền tố http:// cho đồng bộ với định dạng tập train
        found.add(f"http://{dom}")

    return found


def append_domains(path: Path, urls: set[str]) -> int:
    """Ghi nối (append) các URL mới chưa từng xuất hiện vào file CSV."""
    if not urls:
        return 0

    path.parent.mkdir(exist_ok=True)
    existing = load_existing(path)
    new_urls = sorted(u for u in urls if u not in existing)

    if not new_urls:
        return 0

    # Chỉ ghi dòng tiêu đề 'url' nếu file chưa tồn tại hoặc đang rỗng
    write_header = not path.exists() or path.stat().st_size == 0
    with path.open("a", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        if write_header:
            w.writerow(["url"])
        for u in new_urls:
            w.writerow([u])

    return len(new_urls)


def main(max_pages: int = 150):
    """Hàm điều phối chính: duyệt từng trang, bóc tách domain và lưu dần vào CSV."""
    session = requests.Session()
    session.headers.update(HEADERS)
    total_added = 0

    # Tự động chọn dấu nối tham số: nếu BASE_URL đã có '?' thì dùng '&'
    sep = "&" if "?" in BASE_URL else "?"

    for page in range(1, max_pages + 1):
        url = f"{BASE_URL}{sep}page={page}"
        try:
            r = session.get(url, timeout=15)
            r.raise_for_status()
        except requests.RequestException as e:
            print(f"[Trang {page}] Lỗi kết nối: {e}")
            break

        domains = extract_domains(r.text)
        added = append_domains(OUT_FILE, domains)
        total_added += added
        print(f"[Trang {page}/{max_pages}] Tìm thấy {len(domains)} domain | Thêm mới: {added}")

        # Nếu trang trả về không có domain nào thì dừng sớm để tránh quét thừa
        if not domains:
            print("Không tìm thấy dữ liệu mới, dừng quét.")
            break

        # Nghỉ 1.5 giây giữa mỗi trang để tránh làm quá tải server và bị chặn IP
        time.sleep(1.5)

    print(f"Hoàn tất! Tổng số URL mới đã lưu vào {OUT_FILE}: {total_added}")


if __name__ == "__main__":
    main(max_pages=150)
