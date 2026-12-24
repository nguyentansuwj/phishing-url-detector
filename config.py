from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "data" / "malicious_phish.csv"
EXTRA_BENIGN_PATH = BASE_DIR / "data" / "extra_benign.csv"
EXTRA_MALICIOUS_PATH = BASE_DIR / "data" / "extra_malicious.csv"
FEEDBACK_PATH = BASE_DIR / "data" / "approved_feedback.csv"
TINNHIEMMANG_PATH = BASE_DIR / "data" / "tinnhiemmang_malicious.csv"
MODEL_PATH = BASE_DIR / "model.joblib"
MODEL_TEXT_PATH = BASE_DIR / "model_text.joblib"

# Ngưỡng xác suất phân loại dùng chung giữa train.py và predict.py
DANGER_THRESHOLD = 0.70
WARNING_THRESHOLD = 0.40