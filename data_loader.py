from pathlib import Path
import pandas as pd

from config import EXTRA_MALICIOUS_PATH
from features import extract_features


def load_and_clean_data(
    filepath,
    extra_benign_path=None,
    extra_malicious_path=EXTRA_MALICIOUS_PATH,
    sample_size=None,
    random_state=42,
) -> pd.DataFrame:
    df = pd.read_csv(filepath)

    for extra_path in (extra_benign_path, extra_malicious_path):
        if extra_path and Path(extra_path).exists():
            extra_df = pd.read_csv(extra_path)
            df = pd.concat([df, extra_df], ignore_index=True)
            print(f"Đã nạp thêm {len(extra_df):,} dòng từ {extra_path}")
        elif extra_path:
            print(f"CẢNH BÁO: không tìm thấy {extra_path}, bỏ qua.")

    df = df.dropna(subset=["url", "type"]).drop_duplicates(subset=["url"]).copy()
    # 0 = an toàn (benign), 1 = độc hại (phishing, defacement, malware)
    df["label"] = df["type"].apply(lambda t: 0 if str(t).strip().lower() == "benign" else 1)

    if sample_size is not None and len(df) > sample_size:
        df = df.sample(n=sample_size, random_state=random_state)

    return df.reset_index(drop=True)


def build_feature_matrix(df: pd.DataFrame):
    features_list = [extract_features(url) for url in df["url"]]
    X = pd.DataFrame(features_list)
    y = df["label"]
    return X, y