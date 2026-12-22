"""Xuất phản hồi ĐÃ DUYỆT thành dữ liệu train."""
import pandas as pd

from config import FEEDBACK_PATH
from db import get_approved_feedback, init_db

TYPES = {"An toàn": "benign", "Lừa đảo / Độc hại": "phishing"}

init_db()
rows = [{"url": r["url"], "type": TYPES[r["user_expected_label"]]}
        for r in get_approved_feedback() if r["user_expected_label"] in TYPES]
FEEDBACK_PATH.parent.mkdir(exist_ok=True)
pd.DataFrame(rows, columns=["url", "type"]).to_csv(FEEDBACK_PATH, index=False)
print(f"Đã xuất {len(rows)} dòng vào {FEEDBACK_PATH}")
