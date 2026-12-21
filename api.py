from typing import Optional

import joblib
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from config import MODEL_PATH, MODEL_TEXT_PATH
from db import get_scan_history, init_db, log_scan, save_feedback
from predict import predict_url

app = FastAPI(title="Phishing URL Detector API", version="1.0.0")

init_db()

if not MODEL_PATH.exists():
    raise RuntimeError(f"Không tìm thấy mô hình tại {MODEL_PATH}. Hãy chạy train.py trước.")

model = joblib.load(MODEL_PATH)
text_model = joblib.load(MODEL_TEXT_PATH) if MODEL_TEXT_PATH.exists() else None


class PredictRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2000)


class FeedbackRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2000)
    predicted_label: str
    user_expected_label: str
    note: str = Field(default="", max_length=300)
    scan_log_id: Optional[int] = None


def _get_suspicious_signs(r: dict, f: dict) -> list[str]:
    signs = []
    if r.get("fake_brand") or f["is_typosquatting"]:
        signs.append("Giả mạo thương hiệu / Typosquat")
    if f["has_ip_address"]:
        signs.append("Dùng địa chỉ IP")
    if f["is_shortened_url"]:
        signs.append("Link rút gọn")
    if f["has_suspicious_tld"]:
        signs.append("Đuôi miền rủi ro")
    if f["has_suspicious_word"]:
        signs.append(f"Từ khóa nhạy cảm ({f['num_suspicious_words']})")
    if f["is_free_hosting"]:
        signs.append("Hosting miễn phí")
    if r.get("is_gambling"):
        signs.append("Dấu hiệu cờ bạc")
    return signs


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/predict")
def predict(req: PredictRequest):
    url = req.url.strip()
    if not url or any(c in url for c in " <>"):
        raise HTTPException(status_code=400, detail="URL không hợp lệ.")
    r = predict_url(url, model, text_model)
    signs = _get_suspicious_signs(r, r["features"])
    scan_id = log_scan(
        url=r["url"],
        result_label=r["label"],
        level=r["level"],
        risk_score=r["confidence_malicious"],
        suspicious_signs=signs,
    )
    r["scan_log_id"] = scan_id
    r["suspicious_signs"] = signs
    return r


@app.get("/history")
def history(limit: int = 50):
    return {"items": get_scan_history(limit=min(max(limit, 1), 200))}


@app.post("/feedback")
def feedback(req: FeedbackRequest):
    fb_id = save_feedback(
        url=req.url,
        predicted_label=req.predicted_label,
        user_expected_label=req.user_expected_label,
        note=req.note,
        scan_log_id=req.scan_log_id,
    )
    return {"id": fb_id, "status": "saved"}
