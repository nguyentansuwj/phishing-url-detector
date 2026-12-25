import io
import zipfile
from urllib.request import urlopen
import pandas as pd

from config import EXTRA_BENIGN_PATH

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
TOP_N = 30000  # Lấy 30.000 tên miền phổ biến nhất thế giới

# Bổ sung thêm các trang chủ Việt Nam phổ biến (tránh bị sót khỏi top thế giới)
VN_EXTRA = [
    "vnexpress.net", "dantri.com.vn", "tuoitre.vn", "thanhnien.vn",
    "vietnamnet.vn", "zingnews.vn", "znews.vn", "baomoi.com",
    "tinhte.vn", "voz.vn", "24h.com.vn", "kenh14.vn", "cafef.vn",
    "genk.vn", "soha.vn", "vtv.vn", "vov.vn", "nhandan.vn",
    "chinhphu.vn", "dichvucong.gov.vn", "moet.gov.vn", "sgu.edu.vn",
    "hcmus.edu.vn", "hcmut.edu.vn", "uit.edu.vn", "tiki.vn",
    "lazada.vn", "sendo.vn", "thegioididong.com", "fptshop.com.vn",
    "cellphones.com.vn", "phongvu.vn", "gearvn.com", "shopee.vn",
    "vietcombank.com.vn", "techcombank.com", "bidv.com.vn",
    "agribank.com.vn", "mbbank.com.vn", "acb.com.vn", "vpbank.com.vn",
    "tpb.vn", "sacombank.com.vn", "vib.com.vn", "momo.vn", "zalopay.vn",
]


def main():
    print(f"Đang tải danh sách Tranco từ {TRANCO_URL}...")
    with urlopen(TRANCO_URL, timeout=60) as resp:
        data = resp.read()

    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as f:
            df = pd.read_csv(f, header=None, names=["rank", "domain"])

    # Lấy top N toàn cầu + toàn bộ domain .vn có trong bảng 1M
    top_domains = set(df.head(TOP_N)["domain"].dropna().astype(str).str.lower())
    vn_domains = set(
        df[df["domain"].astype(str).str.endswith(".vn")]["domain"]
        .dropna()
        .astype(str)
        .str.lower()
    )

    all_domains = top_domains | vn_domains | set(VN_EXTRA)
    print(
        f"Top {TOP_N:,}: {len(top_domains):,} | "
        f"Domain .vn trong Tranco: {len(vn_domains):,} | "
        f"Tổng hợp (chưa trùng): {len(all_domains):,}"
    )

    # Nếu extra_benign.csv đã có sẵn dữ liệu cũ thì gộp vào
    try:
        old_df = pd.read_csv(EXTRA_BENIGN_PATH)
        if "url" in old_df.columns:
            all_domains |= set(old_df["url"].dropna().astype(str).str.strip())
    except FileNotFoundError:
        pass

    out_df = pd.DataFrame({"url": sorted(all_domains), "type": "benign"})
    out_df.to_csv(EXTRA_BENIGN_PATH, index=False)
    print(f"Đã ghi {len(out_df):,} tên miền sạch vào {EXTRA_BENIGN_PATH}")


if __name__ == "__main__":
    main()