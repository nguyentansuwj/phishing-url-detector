"""Đo tỷ lệ bắt được trên URL lừa đảo mới (và báo nhầm nếu có holdout_benign.csv)."""
import joblib
import pandas as pd

from config import BASE_DIR, MODEL_PATH, MODEL_TEXT_PATH
from predict import predict_url


def _eval_file(path, model, text_model):
    df = pd.read_csv(path)
    df = df.sample(n=min(len(df), 1000), random_state=42)
    return pd.Series([predict_url(u, model, text_model)["level"] for u in df["url"]])


model = joblib.load(MODEL_PATH)
text_model = joblib.load(MODEL_TEXT_PATH) if MODEL_TEXT_PATH.exists() else None
model.n_jobs = 1

mal_path = BASE_DIR / "data" / "holdout_new.csv"
if mal_path.exists():
    levels = _eval_file(mal_path, model, text_model)
    print(f"[Malicious holdout] Số URL: {len(levels):,}")
    print(f"  Cảnh báo (nghi ngờ + độc hại): {(levels != 'safe').mean():.1%}")
    print(f"  Mức độc hại: {(levels == 'danger').mean():.1%}")
else:
    print(f"Không tìm thấy {mal_path}")

benign_path = BASE_DIR / "data" / "holdout_benign.csv"
if benign_path.exists():
    levels = _eval_file(benign_path, model, text_model)
    print(f"[Benign holdout] Số URL: {len(levels):,}")
    print(f"  Báo nhầm (nghi ngờ + độc hại): {(levels != 'safe').mean():.1%}")
    print(f"  Báo nhầm mức độc hại: {(levels == 'danger').mean():.1%}")