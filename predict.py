import re
from urllib.parse import urlsplit

import joblib
import pandas as pd

from config import MODEL_PATH, MODEL_TEXT_PATH
from features import BRANDS, FREE_HOSTS, _TLD, extract_features, is_gambling_url, strip_scheme_and_www

TRUSTED_DOMAINS = set().union(*BRANDS.values())

BLOCKED_TRUSTED_SUBDOMAINS = {
    "docs.google.com",
    "drive.google.com",
    "script.google.com",
    "sites.google.com",
    "forms.gle",
    "github.com",
    "gist.github.com",
}


def is_trusted_domain(url: str, feats: dict) -> bool:
    try:
        p = urlsplit(url if "://" in url else "http://" + url)
        host = (p.hostname or "").lower()
    except ValueError:
        return False

    if (
        feats["has_url_in_query"]
        or feats["has_redirect_param"]
        or (host == "google.com" and p.path.startswith("/url"))
        or host in BLOCKED_TRUSTED_SUBDOMAINS
        or any(host == h or host.endswith("." + h) for h in FREE_HOSTS)
    ):
        return False

    ext = _TLD(host)
    if not ext.domain or not ext.suffix:
        return False
    registered = f"{ext.domain}.{ext.suffix}".lower()
    return registered in TRUSTED_DOMAINS


def predict_url(
    url: str,
    model,
    text_model=None,
    custom_whitelist: set[str] | None = None,
    custom_blacklist: set[str] | None = None,
) -> dict:
    clean_url = url.strip()
    feats = extract_features(clean_url)
    gambling = is_gambling_url(clean_url)

    try:
        host = (urlsplit("http://" + strip_scheme_and_www(clean_url)).hostname or "").lower()
    except ValueError:
        host = ""
    ext = _TLD(host)
    registered = f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else host

    # Lớp 0: Blacklist động từ Admin
    if custom_blacklist and (host in custom_blacklist or registered in custom_blacklist):
        return {
            "url": clean_url,
            "level": "danger",
            "label": "Độc hại / Bị chặn (Blacklist Admin)",
            "confidence_safe": 0.0,
            "confidence_malicious": 100.0,
            "is_trusted": False,
            "is_gambling": gambling,
            "fake_brand": False,
            "features": feats,
        }

    # Lớp 1: Whitelist động từ Admin hoặc các tên miền đã xác thực
    if (custom_whitelist and (host in custom_whitelist or registered in custom_whitelist)) or is_trusted_domain(clean_url, feats):
        return {
            "url": clean_url,
            "level": "safe",
            "label": "An toàn (Tên miền đã xác thực)",
            "confidence_safe": 100.0,
            "confidence_malicious": 0.0,
            "is_trusted": True,
            "is_gambling": False,
            "fake_brand": False,
            "features": feats,
        }

    # Kiểm tra giả mạo thương hiệu theo token (tránh pineappleshop chứa apple)
    host_tokens = set(re.split(r"[.\-_]", host))
    same_name = ext.domain in BRANDS and not feats["has_suspicious_tld"]
    fake_brand = feats["is_typosquatting"] or (
        not same_name and bool(host_tokens & BRANDS.keys())
    )

    # Lớp 2: Dự đoán bằng RF, N-gram hoặc trung bình cả hai
    p_rf = None
    if model is not None:
        X_new = pd.DataFrame([feats])
        p_rf = float(model.predict_proba(X_new)[0][1])

    p_text = None
    if text_model is not None:
        vec, lr = text_model
        p_text = float(lr.predict_proba(vec.transform([strip_scheme_and_www(clean_url)]))[0, 1])

    if p_rf is not None and p_text is not None:
        p_mal = round(((p_rf + p_text) / 2.0) * 100, 2)
    elif p_text is not None:
        p_mal = round(p_text * 100, 2)
    elif p_rf is not None:
        p_mal = round(p_rf * 100, 2)
    else:
        raise ValueError("Cần ít nhất một mô hình (model hoặc text_model) để dự đoán.")

    p_safe = round(100.0 - p_mal, 2)

    if p_mal >= 70.0:
        level, label = "danger", "Độc hại (Rủi ro cao)"
    elif fake_brand:
        level, label = "danger", "Nghi giả mạo thương hiệu"
    elif gambling:
        level, label = "warning", "Cảnh báo cờ bạc / cá độ trực tuyến"
    elif p_mal >= 40.0:
        level, label = "warning", "Nghi ngờ / Cần thận trọng"
    else:
        level, label = "safe", "An toàn"

    return {
        "url": clean_url,
        "level": level,
        "label": label,
        "confidence_safe": p_safe,
        "confidence_malicious": p_mal,
        "is_trusted": False,
        "is_gambling": gambling,
        "fake_brand": bool(fake_brand),
        "features": feats,
    }


if __name__ == "__main__":
    model = joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None
    text_model = joblib.load(MODEL_TEXT_PATH) if MODEL_TEXT_PATH.exists() else None
    print("=== PHISHING URL DETECTOR (nhập 'exit' để thoát) ===")
    while True:
        user_url = input("\nNhập URL cần kiểm tra: ").strip()
        if user_url.lower() == "exit":
            break
        if not user_url:
            continue
        r = predict_url(user_url, model, text_model)
        print(
            f"-> Kết quả: {r['label']} | "
            f"An toàn: {r['confidence_safe']}% | Độc hại: {r['confidence_malicious']}%"
        )
