from pathlib import Path
import pandas as pd

from config import EXTRA_MALICIOUS_PATH, FEEDBACK_PATH, TINNHIEMMANG_PATH
from features import extract_features, strip_scheme_and_www


def load_and_clean_data(
    filepath,
    extra_benign_path=None,
    extra_malicious_path=None,
    tinnhiemmang_path=None,
    sample_size=None,
    random_state=42,
    feedback_path=FEEDBACK_PATH,
) -> pd.DataFrame:
    df = pd.read_csv(filepath)

    for extra_path in (extra_benign_path, extra_malicious_path, tinnhiemmang_path):
        if extra_path and Path(extra_path).exists():
            extra_df = pd.read_csv(extra_path)
            if "type" not in extra_df.columns:
                extra_df["type"] = "phishing"
            df = pd.concat([df, extra_df], ignore_index=True)
            print(f"Đã nạp thêm {len(extra_df):,} dòng từ {extra_path}")
        elif extra_path:
            print(f"CẢNH BÁO: không tìm thấy {extra_path}, bỏ qua.")


    # Nhãn đã được admin duyệt ghi đè nhãn cũ của cùng URL
    if feedback_path and Path(feedback_path).exists():
        fb = pd.read_csv(feedback_path).dropna(subset=["url", "type"])
        key = lambda s: s.map(lambda u: strip_scheme_and_www(str(u).strip()).lower())
        fb = fb[~key(fb["url"]).duplicated(keep="last")]
        df = df.dropna(subset=["url"])
        df = pd.concat([df[~key(df["url"]).isin(set(key(fb["url"])))], fb], ignore_index=True)
        print(f"Đã nạp {len(fb):,} phản hồi đã duyệt")

    df = df.dropna(subset=["url", "type"]).copy()
    # 0 = an toàn (benign), 1 = độc hại (phishing, defacement, malware)
    df["label"] = df["type"].apply(lambda t: 0 if str(t).strip().lower() == "benign" else 1)
    df["_norm_url"] = df["url"].map(lambda u: strip_scheme_and_www(str(u).strip()).lower())
    df = df[df["_norm_url"] != ""]

    # Loại bỏ URL xuất hiện với cả 2 nhãn mâu thuẫn giữa các nguồn dữ liệu
    label_counts = df.groupby("_norm_url")["label"].nunique()
    conflicting = label_counts[label_counts > 1].index
    if len(conflicting):
        print(f"Đã loại {len(conflicting):,} URL có nhãn mâu thuẫn.")
        df = df[~df["_norm_url"].isin(conflicting)]

    df = df.drop_duplicates(subset=["_norm_url"]).drop(columns=["_norm_url"]).copy()

    if sample_size is not None and len(df) > sample_size:
        df = df.sample(n=sample_size, random_state=random_state)

    return df.reset_index(drop=True)


def build_feature_matrix(df: pd.DataFrame):
    features_list = [extract_features(url) for url in df["url"]]
    X = pd.DataFrame(features_list)
    y = df["label"]
    return X, y