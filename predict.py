import posixpath
import re
from urllib.parse import unquote, urlsplit

import joblib
import pandas as pd

import intel
from config import DANGER_THRESHOLD, MODEL_PATH, MODEL_TEXT_PATH, WARNING_THRESHOLD
from features import (
    BRANDS,
    FREE_HOSTS,
    SUBDOMAIN_BRAND_ALLOWLIST,
    _TLD,
    extract_features,
    is_gambling_url,
    strip_scheme_and_www,
)

# Chỉ dùng để nạp 1 lần vào DB từ giao diện Admin
DEFAULT_TRUSTED_DOMAINS = set().union(*BRANDS.values())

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

# Các nền tảng ai cũng có thể đăng nội dung trực tiếp trên tên miền gốc -> không tin tuyệt đối qua Whitelist
BLOCKED_WHITELIST_DOMAINS = {
    "github.com", "gist.github.com", "githubusercontent.com", "gitlab.com",
    "dropbox.com", "amazonaws.com", "windows.net", "azurewebsites.net",
    "cloudfront.net", "notion.site", "notion.so", "sharepoint.com",
    "discord.com", "discordapp.com", "t.me", "telegram.me",
    "medium.com", "wordpress.com", "onrender.com", "herokuapp.com",
    "googleapis.com", "forms.office.com", "live.com", "mediafire.com",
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


def is_safe_for_whitelist(url: str, feats: dict) -> bool:
    """Chặn các kỹ thuật lách Whitelist: NUL, backslash, @, port, redirect, nền tảng tự đăng."""
    clean_url = url.strip()
    if "\x00" in clean_url:
        return False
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
    path = "/" + posixpath.normpath(unquote(p.path)).lstrip("/").lower() + "/"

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

    if registered in BLOCKED_WHITELIST_DOMAINS or bare_host in BLOCKED_WHITELIST_DOMAINS:
        return False

    if any(registered == dom and path.startswith(prefix.rstrip("/") + "/") for dom, prefix in BLOCKED_REDIRECT_PATHS):
        return False

    return True


# Nơi người ngoài đăng được nội dung: không hạ mức cảnh báo dù tên miền phổ biến
USER_CONTENT_DOMAINS = {
    "google.com", "github.com", "githubusercontent.com", "gitlab.com", "dropbox.com", "amazonaws.com",
    "windows.net", "azurewebsites.net", "cloudfront.net", "notion.site", "notion.so", "sharepoint.com",
    "discord.com", "discordapp.com", "t.me", "telegram.me", "facebook.com", "medium.com", "wordpress.com",
    "onrender.com", "herokuapp.com", "googleapis.com", "forms.office.com", "live.com", "mediafire.com",
}
NOT_FOUND_LABEL = "Chưa phát hiện dấu hiệu nguy hiểm"


def _can_downgrade(url: str, host: str, registered: str, feats: dict) -> bool:
    return (
        intel.is_popular(registered)
        and registered not in USER_CONTENT_DOMAINS
        and host not in USER_CONTENT_DOMAINS
        and not feats["is_shortened_url"]
        and not feats["has_ip_address"]
        and not feats["has_risky_extension"]
        and not feats["has_dangerous_scheme"]
        and is_safe_for_whitelist(url, feats)
    )


def get_suspicious_signs(r: dict, f: dict) -> list[str]:
    """Hàm dùng chung cho cả app.py và api.py."""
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


def predict_url(
    url: str,
    model,
    text_model=None,
    custom_whitelist: set[str] | None = None,
    custom_blacklist: set[str] | None = None,
) -> dict:
    clean_url = url.replace("\x00", "").strip()
    feats = extract_features(clean_url)
    gambling = is_gambling_url(clean_url)

    try:
        host = (urlsplit("http://" + strip_scheme_and_www(clean_url)).hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
    ext = _TLD(host)
    registered = f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else host

    # Lớp 0: Blacklist động từ Admin (ưu tiên cao nhất)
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

    # Nguồn URL độc hại đã biết (so khớp tại chỗ)
    if intel.is_known_malicious(clean_url):
        return {
            "url": clean_url,
            "level": "danger",
            "label": "Độc hại (có trong danh sách cảnh báo)",
            "confidence_safe": 0.0,
            "confidence_malicious": 100.0,
            "is_trusted": False,
            "is_gambling": gambling,
            "fake_brand": False,
            "features": feats,
        }

    # Lớp 1: Whitelist động từ Admin + BẮT BUỘC qua kiểm tra an toàn
    if (
        custom_whitelist
        and (host in custom_whitelist or registered in custom_whitelist)
        and is_safe_for_whitelist(clean_url, feats)
    ):
        return {
            "url": clean_url,
            "level": "safe",
            "label": "Trong danh sách tin cậy (Whitelist Admin)",
            "confidence_safe": 100.0,
            "confidence_malicious": 0.0,
            "is_trusted": True,
            "is_gambling": False,
            "fake_brand": False,
            "features": feats,
        }

    # Kiểm tra giả mạo thương hiệu theo token trên subdomain + domain
    if registered in SUBDOMAIN_BRAND_ALLOWLIST:
        non_suffix_host = ext.domain
    else:
        non_suffix_host = ".".join(part for part in (ext.subdomain, ext.domain) if part)
    host_tokens = set(re.split(r"[.\-_]", non_suffix_host))
    matched_brands = host_tokens & BRANDS.keys()
    brand_spoof = any(registered not in BRANDS[b] for b in matched_brands)
    fake_brand = bool(feats["is_typosquatting"] or brand_spoof)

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

    if p_mal >= DANGER_THRESHOLD * 100:
        level, label = "danger", "Độc hại (Rủi ro cao)"
    elif fake_brand:
        level, label = "danger", "Nghi giả mạo thương hiệu"
    elif gambling:
        level, label = "warning", "Cảnh báo cờ bạc / cá độ trực tuyến"
    elif p_mal >= WARNING_THRESHOLD * 100:
        level, label = "warning", "Nghi ngờ / Cần thận trọng"
    else:
        level, label = "safe", NOT_FOUND_LABEL

    # Tên miền phổ biến: hạ một mức, chỉ khi cảnh báo đến từ điểm mô hình
    if level != "safe" and not fake_brand and not gambling and _can_downgrade(clean_url, host, registered, feats):
        if level == "danger":
            level, label = "warning", "Cần thận trọng (tên miền phổ biến)"
        else:
            level, label = "safe", NOT_FOUND_LABEL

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
