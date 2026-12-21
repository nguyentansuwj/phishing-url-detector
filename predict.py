import re
from urllib.parse import urlsplit

import joblib
import pandas as pd

from config import DANGER_THRESHOLD, MODEL_PATH, MODEL_TEXT_PATH, WARNING_THRESHOLD
from features import BRANDS, FREE_HOSTS, _TLD, extract_features, is_gambling_url, strip_scheme_and_www

TRUSTED_DOMAINS = set().union(*BRANDS.values())

BLOCKED_TRUSTED_SUBDOMAINS = {
    "docs.google.com",
    "drive.google.com",
    "script.google.com",
    "sites.google.com",
    "translate.google.com",
    "forms.gle",
    "github.com",
    "gist.github.com",
}

BLOCKED_REDIRECT_PATHS = (
    ("google.com", "/url"),
    ("google.com.vn", "/url"),
    ("google.com", "/amp/"),
    ("google.com.vn", "/amp/"),
    ("facebook.com", "/l.php"),
    ("youtube.com", "/redirect"),
    ("openai.com", "/redirect"),
)


def is_trusted_domain(url: str, feats: dict) -> bool:
    clean_url = url.strip()
    # Chặn backslash trước query/fragment để tránh lệch cách parse giữa Python và trình duyệt
    if "\\" in clean_url.split("?", 1)[0].split("#", 1)[0]:
        return False

    try:
        p = urlsplit(clean_url if "://" in clean_url else "http://" + clean_url)
        host = (p.hostname or "").lower().rstrip(".")
    except ValueError:
        return False

    if not host:
        return False

    bare_host = host.removeprefix("www.")
    path = p.path.lower()

    if (
        feats["has_at_symbol"]
        or feats["has_port"]
        or feats["has_url_in_query"]
        or feats["has_redirect_param"]
        or host in BLOCKED_TRUSTED_SUBDOMAINS
        or bare_host in BLOCKED_TRUSTED_SUBDOMAINS
        or any(bare_host == h or bare_host.endswith("." + h) for h in FREE_HOSTS)
    ):
        return False

    ext = _TLD(bare_host)
    if not ext.domain or not ext.suffix:
        return False
    registered = f"{ext.domain}.{ext.suffix}".lower()

    if any(registered == dom and path.startswith(prefix) for dom, prefix in BLOCKED_REDIRECT_PATHS):
        return False

    return registered in TRUSTED_DOMAINS


def predict_url(url: str, model, text_model=None) -> dict:
    clean_url = url.strip()
    feats = extract_features(clean_url)
    gambling = is_gambling_url(clean_url)

    # Lớp 1: Whitelist các tên miền đã xác thực
    if is_trusted_domain(clean_url, feats):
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

    # Kiểm tra giả mạo thương hiệu theo token trên subdomain + domain (bỏ qua suffix như .github.io)
    try:
        host = (urlsplit("http://" + strip_scheme_and_www(clean_url)).hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
    ext = _TLD(host)
    registered = f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else host
    non_suffix_host = ".".join(part for part in (ext.subdomain, ext.domain) if part)
    host_tokens = set(re.split(r"[.\-_]", non_suffix_host))
    matched_brands = host_tokens & BRANDS.keys()
    brand_spoof = any(registered not in BRANDS[b] for b in matched_brands)
    fake_brand = bool(feats["is_typosquatting"] or brand_spoof)

    # Lớp 2: Dự đoán bằng mô hình RF (+ trung bình với N-gram nếu có)
    X_new = pd.DataFrame([feats])
    p_rf = float(model.predict_proba(X_new)[0][1])

    if text_model is not None:
        vec, lr = text_model
        p_text = float(lr.predict_proba(vec.transform([strip_scheme_and_www(clean_url)]))[0, 1])
        p_mal = round(((p_rf + p_text) / 2.0) * 100, 2)
    else:
        p_mal = round(p_rf * 100, 2)

    p_safe = round(100.0 - p_mal, 2)

    if p_mal >= DANGER_THRESHOLD * 100:
        level, label = "danger", "Độc hại (Rủi ro cao)"
    elif fake_brand:
        level, label = "danger", "Nghi giả mạo thương hiệu"
    elif gambling:
        level, label = "warning", "Cảnh báo cờ bạc / cá độ trực tuyến"
    elif p_mal >= WARNING_THRESHOLD * 100:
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
        "fake_brand": fake_brand,
        "features": feats,
    }


if __name__ == "__main__":
    model = joblib.load(MODEL_PATH)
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