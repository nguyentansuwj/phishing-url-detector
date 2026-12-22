import hmac
import os
from typing import Optional

import joblib
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from psycopg.errors import ForeignKeyViolation
from pydantic import BaseModel, Field

import ratelimit
from config import MODEL_PATH, MODEL_TEXT_PATH
from db import get_rule_sets, get_scan_history, init_db, log_scan, save_feedback
from predict import get_suspicious_signs, predict_url

app = FastAPI(title="Phishing URL Detector API", version="1.0.0")

init_db()

model = joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None
text_model = joblib.load(MODEL_TEXT_PATH) if MODEL_TEXT_PATH.exists() else None

if model is None and text_model is None:
    raise RuntimeError(
        "Không tìm thấy mô hình (model.joblib hoặc model_text.joblib). "
        "Hãy chạy train.py trước."
    )


def require_key(x_api_key: str = Header(default="")):
    key = os.getenv("ADMIN_API_KEY", "")
    if not key or not hmac.compare_digest(x_api_key.encode(), key.encode()):
        raise HTTPException(status_code=401, detail="Không có quyền truy cập.")


def limit(name: str, per_minute: int):
    def check(request: Request):
        ip = request.client.host if request.client else "?"
        if not ratelimit.allow(f"{name}:{ip}", per_minute, 60):
            raise HTTPException(status_code=429, detail="Quá nhiều yêu cầu, thử lại sau 1 phút.")
    return Depends(check)


class PredictRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2000)


class FeedbackRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2000)
    predicted_label: str = Field(..., min_length=1, max_length=200)
    user_expected_label: str = Field(..., min_length=1, max_length=200)
    note: str = Field(default="", max_length=300)
    scan_log_id: Optional[int] = None


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/predict", dependencies=[limit("predict", 30)])
def predict(req: PredictRequest):
    url = req.url.strip()
    if not url or "\x00" in url or any(c in url for c in " <>"):
        raise HTTPException(status_code=400, detail="URL không hợp lệ.")

    custom_wl, custom_bl = get_rule_sets()
    r = predict_url(
        url,
        model,
        text_model,
        custom_whitelist=custom_wl,
        custom_blacklist=custom_bl,
    )
    signs = get_suspicious_signs(r, r["features"])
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


@app.get("/history", dependencies=[Depends(require_key)])
def history(limit: int = 50):
    return {"items": get_scan_history(limit=min(max(limit, 1), 200))}


@app.post("/feedback", dependencies=[limit("feedback", 5)])
def feedback(req: FeedbackRequest):
    if "\x00" in req.url or "\x00" in req.predicted_label or "\x00" in req.user_expected_label:
        raise HTTPException(status_code=400, detail="Dữ liệu chứa ký tự không hợp lệ.")
    try:
        fb_id = save_feedback(
            url=req.url,
            predicted_label=req.predicted_label,
            user_expected_label=req.user_expected_label,
            note=req.note,
            scan_log_id=req.scan_log_id,
        )
    except ForeignKeyViolation:
        raise HTTPException(status_code=400, detail="scan_log_id không tồn tại.")
    return {"id": fb_id, "status": "saved"}
