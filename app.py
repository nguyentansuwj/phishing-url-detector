import html
import urllib.parse

import joblib
import streamlit as st

from config import MODEL_PATH, MODEL_TEXT_PATH
from features import _TLD
from predict import predict_url

st.set_page_config(
    page_title="Phishing URL Detector",
    page_icon="🛡️",
    layout="wide",
)

from features import parse_ip

def is_valid_url(u):
    try:
        host = urllib.parse.urlsplit(u if "://" in u else "http://" + u).hostname or ""
    except ValueError:
        return False
    if any(c in u for c in " <>"):
        return False
    return "." in host or parse_ip(host) is not None


# Custom CSS phong cách Dark Security Dashboard (kiểu ChongLuaDao)
st.markdown(
    """
    <style>
    .stApp {
        background-color: #14181b;
        color: #e6edf3;
    }
    .hero-title {
        text-align: center;
        font-size: 2.2rem;
        font-weight: 700;
        color: #f0f6fc;
        margin-bottom: 0.3rem;
    }
    .hero-sub {
        text-align: center;
        color: #9ba3ab;
        margin-bottom: 1.5rem;
    }
    .card {
        background-color: #1d2226;
        border: 1px solid #2d343a;
        border-radius: 12px;
        padding: 18px 20px;
        margin-bottom: 16px;
        min-height: 280px;
    }
    .card-title {
        font-size: 1.05rem;
        font-weight: 600;
        color: #d0d7de;
        margin-bottom: 12px;
        display: flex;
        align-items: center;
        gap: 6px;
    }
    .verdict-banner {
        border-radius: 8px;
        padding: 14px;
        text-align: center;
        font-size: 1.45rem;
        font-weight: 700;
        color: #ffffff;
        margin-bottom: 16px;
    }
    .verdict-safe { background-color: #198754; }
    .verdict-warning { background-color: #d97706; }
    .verdict-danger { background-color: #dc2626; }
    .check-row {
        display: flex;
        justify-content: space-between;
        padding: 8px 0;
        border-bottom: 1px solid #2a3036;
        font-size: 0.92rem;
    }
    .check-row:last-child { border-bottom: none; }
    .badge-ok { color: #34d399; font-weight: 600; }
    .badge-warn { color: #fbbf24; font-weight: 600; }
    .badge-bad { color: #f87171; font-weight: 600; }
    .info-label { color: #9ba3ab; font-size: 0.88rem; }
    .info-val { color: #f0f6fc; font-weight: 600; font-size: 0.92rem; text-align: right; }
    .ext-link-btn {
        display: block;
        text-align: center;
        background-color: #252b30;
        border: 1px solid #374151;
        border-radius: 8px;
        padding: 10px 14px;
        color: #e6edf3 !important;
        text-decoration: none !important;
        font-weight: 600;
        margin-top: 6px;
    }
    .ext-link-btn:hover {
        border-color: #22c55e;
        background-color: #2b333a;
    }
    div.stButton > button[kind="primary"] {
        background-color: #22c55e;
        border-color: #22c55e;
        color: #0b1115;
        font-weight: 700;
        height: 42px;
    }
    div.stButton > button[kind="primary"]:hover {
        background-color: #16a34a;
        border-color: #16a34a;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def load_model():
    rf = joblib.load(MODEL_PATH)
    text_m = joblib.load(MODEL_TEXT_PATH) if MODEL_TEXT_PATH.exists() else None
    return rf, text_m


model, text_model = load_model()

# --- HEADER & SEARCH BAR ---
st.markdown('<div class="hero-title">🛡️ Kiểm tra lừa đảo & URL độc hại</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="hero-sub">Phân tích cấu trúc đường dẫn bằng Machine Learning — offline, không truy cập link đích.</div>',
    unsafe_allow_html=True,
)


_, search_col, _ = st.columns([1, 2.6, 1])
with search_col:
    c_input, c_btn = st.columns([4, 1.1])
    with c_input:
        user_url = st.text_input(
    "URL",
    max_chars=2000,
    label_visibility="collapsed",
    placeholder="Nhập đường link cần kiểm tra "
)

    with c_btn:
        submitted = st.button("🔍 Kiểm tra", type="primary", use_container_width=True)

st.write("")

# --- RESULTS ---
if submitted:
    if not user_url.strip():
        st.warning("Vui lòng nhập một đường link (URL) để kiểm tra.")

    elif not is_valid_url(user_url.strip()):
        st.warning("Đường link không hợp lệ, vui lòng kiểm tra lại.")
    else:
        r = predict_url(user_url, model, text_model)
        f = r["features"]
        ext = _TLD(r["url"])
        registered = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else (ext.domain or "Không xác định")
        safe_url = html.escape(r["url"])
        safe_registered = html.escape(registered)
        safe_subdomain = html.escape(ext.subdomain or "—")
        safe_suffix = html.escape(f".{ext.suffix}" if ext.suffix else "—")

        if r["level"] == "safe":
            banner_cls, banner_text = "verdict-safe", "Có thể an toàn"
        elif r.get("is_gambling") and r["level"] == "warning":
            banner_cls, banner_text = "verdict-warning", "Nghi ngờ / Cờ bạc trực tuyến"
        elif r["level"] == "warning":
            banner_cls, banner_text = "verdict-warning", "Nghi ngờ / Thận trọng"
        else:
            banner_cls, banner_text = "verdict-danger", "Cảnh báo độc hại"

        col1, col2, col3 = st.columns([1.25, 1.15, 1.1])

        # CỘT 1: Kết luận & Kiểm tra nhanh
        with col1:
            checks = [
                ("Danh sách tin cậy (Whitelist)", "An toàn" if "xác thực" in r["label"] else "Không có", "badge-ok" if "xác thực" in r["label"] else "badge-warn"),
                ("Giả mạo thương hiệu (Typosquat)", "Phát hiện" if f["is_typosquatting"] else "Không thấy", "badge-bad" if f["is_typosquatting"] else "badge-ok"),
                ("Dùng địa chỉ IP trực tiếp", "Phát hiện" if f["has_ip_address"] else "Không thấy", "badge-bad" if f["has_ip_address"] else "badge-ok"),
                ("Link rút gọn (bit.ly, ...)", "Có" if f["is_shortened_url"] else "Không thấy", "badge-warn" if f["is_shortened_url"] else "badge-ok"),
                ("Đuôi miền rủi ro (.cc, .xyz...)", "Có" if f["has_suspicious_tld"] else "Không thấy", "badge-warn" if f["has_suspicious_tld"] else "badge-ok"),
                ("Từ khóa nhạy cảm (login, otp...)", f"Có ({f['num_suspicious_words']})" if f["has_suspicious_word"] else "Không thấy", "badge-warn" if f["has_suspicious_word"] else "badge-ok"),
                ("Hosting miễn phí", "Có" if f["is_free_hosting"] else "Không thấy", "badge-warn" if f["is_free_hosting"] else "badge-ok"),
                ("Dấu hiệu cá độ / cờ bạc", "Phát hiện" if r.get("is_gambling") else "Không thấy", "badge-warn" if r.get("is_gambling") else "badge-ok"),
            ]
            rows_html = "".join(
                f'<div class="check-row"><span>{name}</span><span class="{cls}">{val}</span></div>'
                for name, val, cls in checks
            )
            st.markdown(
                f"""
                <div class="card">
                    <div class="card-title">📊 Kết quả phân tích</div>
                    <div class="verdict-banner {banner_cls}">{banner_text}</div>
                    <div style="font-size:0.85rem;color:#9ba3ab;margin-bottom:8px;">Kiểm tra dấu hiệu cấu trúc</div>
                    {rows_html}
                </div>
                """,
                unsafe_allow_html=True,
            )

        # CỘT 2: Phân tích AI & Xác suất
        with col2:
            model_title = "🤖 Phân tích AI (RF + N-gram)" if text_model is not None else "🤖 Phân tích AI (Random Forest)"
            st.markdown(
                f"""
                <div class="card">
                    <div class="card-title">{model_title}</div>
                    <div style="font-size:0.9rem;color:#9ba3ab;margin-bottom:6px;">URL đã kiểm tra:</div>
                    <div style="background:#14181b;padding:8px 10px;border-radius:6px;font-family:monospace;font-size:0.85rem;word-break:break-all;margin-bottom:14px;">
                        {safe_url}
                    </div>
                    <div class="check-row">
                        <span class="info-label">Độ tin cậy An toàn</span>
                        <span class="badge-ok" style="font-size:1.1rem;">{r['confidence_safe']}%</span>
                    </div>
                    <div class="check-row">
                        <span class="info-label">Rủi ro Độc hại</span>
                        <span class="badge-bad" style="font-size:1.1rem;">{r['confidence_malicious']}%</span>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.progress(r["confidence_malicious"] / 100)

        # CỘT 3: Thông tin bổ sung
        with col3:
            info_rows = [
                ("Tên miền chính", safe_registered),
                ("Subdomain", safe_subdomain),
                ("Đuôi miền (TLD)", safe_suffix),
                ("Độ dài URL (sạch)", f"{f['url_length']} ký tự"),
                ("Độ dài Path", f"{f['path_length']} ký tự"),
                ("Độ hỗn loạn (Entropy)", f"{f['url_entropy']}"),
                ("Số dấu gạch ngang (-)", f"{f['num_hyphens']}"),
                ("Số chữ số", f"{f['num_digits']} ({round(f['digit_ratio']*100, 1)}%)"),
            ]
            info_html = "".join(
                f'<div class="check-row"><span class="info-label">{k}</span><span class="info-val">{v}</span></div>'
                for k, v in info_rows
            )
            st.markdown(
                f"""
                <div class="card">
                    <div class="card-title">🧾 Thông tin bổ sung</div>
                    {info_html}
                </div>
                """,
                unsafe_allow_html=True,
            )

        # --- KHU VỰC KIỂM TRA THÊM ---
        st.markdown("#### 🔎 Kiểm tra thêm trên bên thứ ba")
        encoded = urllib.parse.quote(r["url"], safe="")
        host_for_scam = urllib.parse.quote(registered, safe="")
        e1, e2, e3 = st.columns(3)
        with e1:
            st.markdown(
                f'<a class="ext-link-btn" href="https://www.virustotal.com/gui/search/{encoded}" target="_blank">VirusTotal ↗</a>',
                unsafe_allow_html=True,
            )
        with e2:
            st.markdown(
                f'<a class="ext-link-btn" href="https://urlscan.io/search/#{encoded}" target="_blank">urlscan.io ↗</a>',
                unsafe_allow_html=True,
            )
        with e3:
            st.markdown(
                f'<a class="ext-link-btn" href="https://www.scamadviser.com/check-website/{host_for_scam}" target="_blank">ScamAdviser ↗</a>',
                unsafe_allow_html=True,
            )

st.write("")
st.caption(
    "Lưu ý: Công cụ này sử dụng mô hình học máy tĩnh (offline), không thay thế hoàn toàn các hệ thống tra cứu WHOIS/Threat Intelligence thời gian thực."
)