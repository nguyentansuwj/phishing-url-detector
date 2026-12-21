"""Đo tỷ lệ bắt được trên URL lừa đảo mới, không nằm trong dữ liệu train."""
import joblib
import pandas as pd

from config import BASE_DIR, MODEL_PATH, MODEL_TEXT_PATH
from predict import predict_url

df = pd.read_csv(BASE_DIR / "data" / "holdout_new.csv")
df = df.sample(n=min(len(df), 1000), random_state=42)
model, text_model = joblib.load(MODEL_PATH), joblib.load(MODEL_TEXT_PATH)
model.n_jobs = 1
levels = pd.Series([predict_url(u, model, text_model)["level"] for u in df["url"]])
print(f"Số URL: {len(levels):,}")
print(f"Cảnh báo (nghi ngờ + độc hại): {(levels != 'safe').mean():.1%}")
print(f"Mức độc hại: {(levels == 'danger').mean():.1%}")