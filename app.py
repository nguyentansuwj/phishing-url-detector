import hmac
import html
import os
import urllib.parse

import joblib
import pandas as pd
import streamlit as st

from config import DANGER_THRESHOLD, MODEL_PATH, MODEL_TEXT_PATH, WARNING_THRESHOLD
from db import (
    add_domain_rule,
    clear_scan_history,
    delete_domain_rule,
    delete_feedback,
    get_domain_rules,
    get_feedbacks,
    get_scan_history,
    get_scan_stats,
    init_db,
    log_scan,
    save_feedback,
    update_domain_rule,
)
from features import _TLD, parse_ip
from predict import predict_url

st.set_page_config(
    page_title="Phishing URL Detector",
    page_icon="🛡️",
    layout="wide",
)


def defang_url(url: str) -> str:
    return (
        str(url)
        .replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


init_db()


def is_valid_url(u: str) -> bool:
    try:
        host = urllib.parse.urlsplit(u if "://" in u else "http://" + u).hostname or ""
    except ValueError:
        return False
    if any(c in u for c in " <>"):
        return False
    return "." in host or parse_ip(host) is not None


def get_suspicious_signs(r: dict, f: dict) -> list[str]:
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
    rf = joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None
    text_m = joblib.load(MODEL_TEXT_PATH) if MODEL_TEXT_PATH.exists() else None
    if rf is None and text_m is None:
        raise FileNotFoundError(
            "Không tìm thấy mô hình (model.joblib hoặc model_text.joblib). "
            "Hãy chạy `python3 train.py` trước khi mở giao diện web."
        )
    return rf, text_m


try:
    model, text_model = load_model()
except FileNotFoundError as exc:
    st.error(str(exc))
    st.stop()

# --- HEADER & SEARCH BAR ---
st.markdown('<div class="hero-title">🛡️ Kiểm tra lừa đảo & URL độc hại</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="hero-sub">Phân tích cấu trúc đường dẫn bằng Machine Learning — offline, không truy cập link đích.</div>',
    unsafe_allow_html=True,
)

_, search_col, _ = st.columns([1, 2.6, 1])
with search_col:
    with st.form("check_url_form"):
        c_input, c_btn = st.columns([4, 1.1])
        with c_input:
            user_url = st.text_input(
                "URL",
                max_chars=2000,
                label_visibility="collapsed",
                placeholder="Nhập đường link cần kiểm tra",
            )
        with c_btn:
            submitted = st.form_submit_button("🔍 Kiểm tra", type="primary", use_container_width=True)

st.write("")

if submitted:
    if not user_url.strip():
        st.warning("Vui lòng nhập một đường link (URL) để kiểm tra.")
    elif not is_valid_url(user_url.strip()):
        st.warning("Đường link không hợp lệ, vui lòng kiểm tra lại.")
    else:
        rules = get_domain_rules()
        custom_wl = {x["domain"] for x in rules if x["rule_type"] == "whitelist"}
        custom_bl = {x["domain"] for x in rules if x["rule_type"] == "blacklist"}
        r = predict_url(
            user_url,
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
        st.session_state["last_scan"] = {"id": scan_id, "result": r}

# Chỉ hiện tab Admin khi truy cập kèm ?admin=1 (có thể đổi tên key nếu muốn)
show_admin = st.query_params.get("admin") == "1"

if show_admin:
    tab_scan, tab_history, tab_admin = st.tabs(
        ["🔍 Phân tích URL", "📜 Lịch sử quét", "🔒 Quản trị (Admin)"]
    )
else:
    tab_scan, tab_history = st.tabs(["🔍 Phân tích URL", "📜 Lịch sử quét"])
    tab_admin = None

with tab_scan:
    if "last_scan" not in st.session_state:
        st.info("Nhập một đường link ở trên và nhấn **Kiểm tra** để xem phân tích chi tiết.")
    else:
        scan_id = st.session_state["last_scan"]["id"]
        r = st.session_state["last_scan"]["result"]
        f = r["features"]
        try:
            parsed_host = (
                urllib.parse.urlsplit(r["url"] if "://" in r["url"] else "http://" + r["url"]).hostname or ""
            ).rstrip(".")
        except ValueError:
            parsed_host = ""
        ext = _TLD(parsed_host)
        registered = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else (parsed_host or "Không xác định")
        safe_url = html.escape(r["url"])
        safe_registered = html.escape(registered)
        safe_subdomain = html.escape(ext.subdomain or "—")
        safe_suffix = html.escape(f".{ext.suffix}" if ext.suffix else "—")
        safe_label = html.escape(r["label"])

        if r["level"] == "safe":
            banner_cls = "verdict-safe"
        elif r["level"] == "warning":
            banner_cls = "verdict-warning"
        else:
            banner_cls = "verdict-danger"

        col1, col2, col3 = st.columns([1.25, 1.15, 1.1])

        # CỘT 1: Kết luận & Kiểm tra nhanh
        with col1:
            brand_flagged = bool(r.get("fake_brand") or f["is_typosquatting"])
            is_trusted = bool(r.get("is_trusted"))
            checks = [
                ("Danh sách tin cậy (Whitelist)", "An toàn" if is_trusted else "Không có", "badge-ok" if is_trusted else "badge-warn"),
                ("Giả mạo thương hiệu / Typosquat", "Phát hiện" if brand_flagged else "Không thấy", "badge-bad" if brand_flagged else "badge-ok"),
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
                    <div class="verdict-banner {banner_cls}">{safe_label}</div>
                    <div style="font-size:0.85rem;color:#9ba3ab;margin-bottom:8px;">Kiểm tra dấu hiệu cấu trúc</div>
                    {rows_html}
                </div>
                """,
                unsafe_allow_html=True,
            )

        # CỘT 2: Phân tích AI & Xác suất
        with col2:
            if model is not None and text_model is not None:
                model_title = "🤖 Phân tích AI (RF + N-gram)"
            elif text_model is not None:
                model_title = "🤖 Phân tích AI (TF-IDF + N-gram)"
            else:
                model_title = "🤖 Phân tích AI (Random Forest)"
            mal_pct = max(0.0, min(100.0, float(r["confidence_malicious"])))
            bar_color = (
                "#dc2626"
                if mal_pct >= DANGER_THRESHOLD * 100
                else ("#d97706" if mal_pct >= WARNING_THRESHOLD * 100 else "#22c55e")
            )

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
                    <div style="background:#14181b;border-radius:999px;height:10px;margin-top:14px;overflow:hidden;">
                        <div style="width:{mal_pct:.1f}%;background:{bar_color};height:100%;border-radius:999px;"></div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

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

        # --- FORM PHẢN HỒI BÁO NHẦM ---
        with st.expander("🚩 Kết quả chưa chính xác? Báo cáo phân loại nhầm"):
            with st.form("feedback_form", clear_on_submit=True):
                expected = st.selectbox(
                    "Theo bạn, URL này thực chất là:",
                    ["An toàn", "Lừa đảo / Độc hại", "Nghi ngờ / Cờ bạc"],
                )
                note = st.text_input("Ghi chú thêm (không bắt buộc)", max_chars=300)
                send_fb = st.form_submit_button("Gửi phản hồi")
                if send_fb:
                    save_feedback(
                        url=r["url"],
                        predicted_label=r["label"],
                        user_expected_label=expected,
                        note=note,
                        scan_log_id=scan_id,
                    )
                    st.success("Đã ghi nhận phản hồi của bạn vào hệ thống!")

        # --- KHU VỰC KIỂM TRA THÊM ---
        st.markdown("#### 🔎 Kiểm tra thêm trên bên thứ ba")
        encoded = urllib.parse.quote(r["url"], safe="")
        host_for_scam = urllib.parse.quote(registered, safe="")
        e1, e2, e3 = st.columns(3)
        with e1:
            st.markdown(
                f'<a class="ext-link-btn" href="https://www.virustotal.com/gui/search/{encoded}" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>',
                unsafe_allow_html=True,
            )
        with e2:
            st.markdown(
                f'<a class="ext-link-btn" href="https://urlscan.io/search/#{encoded}" target="_blank" rel="noopener noreferrer">urlscan.io ↗</a>',
                unsafe_allow_html=True,
            )
        with e3:
            st.markdown(
                f'<a class="ext-link-btn" href="https://www.scamadviser.com/check-website/{host_for_scam}" target="_blank" rel="noopener noreferrer">ScamAdviser ↗</a>',
                unsafe_allow_html=True,
            )

with tab_history:
    st.subheader("Lịch sử URL đã quét (chỉ hiển thị dạng văn bản)")
    history = get_scan_history(limit=50)
    if not history:
        st.info("Chưa có lượt quét nào được lưu.")
    else:
        df_hist = pd.DataFrame(history)[
            ["scanned_at", "url", "result_label", "risk_score", "suspicious_signs"]
        ].rename(
            columns={
                "scanned_at": "Thời gian quét",
                "url": "URL (text thuần)",
                "result_label": "Kết quả phân loại",
                "risk_score": "Rủi ro (%)",
                "suspicious_signs": "Dấu hiệu đáng ngờ",
            }
        )
        df_hist["Rủi ro (%)"] = df_hist["Rủi ro (%)"].map(lambda x: f"{x:.2f}%")
        df_hist["URL (text thuần)"] = df_hist["URL (text thuần)"].apply(defang_url)
        st.table(df_hist)

    if tab_admin is not None:
     with tab_admin:
        st.subheader("🔒 Bảng điều khiển Quản trị viên")
        admin_password = os.getenv("ADMIN_PASSWORD", "")

        if not admin_password:
            st.info("Chưa cấu hình biến môi trường `ADMIN_PASSWORD` trên server.")
        else:
            pwd = st.text_input("Nhập mật khẩu Admin", type="password", key="admin_pwd")
            if pwd and hmac.compare_digest(pwd, admin_password):
                st.success("Đã xác thực quyền Admin.")

                # --- PHẦN 4: THỐNG KÊ HỆ THỐNG ---
                st.markdown("### 📊 1. Thống kê hệ thống")
                stats = get_scan_stats()
                total = int(stats.get("total") or 0)
                safe_c = int(stats.get("safe_count") or 0)
                warn_c = int(stats.get("warning_count") or 0)
                danger_c = int(stats.get("danger_count") or 0)

                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Tổng lượt quét", total)
                m2.metric("An toàn", f"{safe_c} ({(safe_c / total * 100) if total else 0:.1f}%)")
                m3.metric("Nghi ngờ", f"{warn_c} ({(warn_c / total * 100) if total else 0:.1f}%)")
                m4.metric("Độc hại", f"{danger_c} ({(danger_c / total * 100) if total else 0:.1f}%)")

                st.divider()

                # --- PHẦN 1: QUẢN LÝ LỊCH SỬ QUÉT ---
                st.markdown("### 🧹 2. Quản lý lịch sử quét")
                all_hist = get_scan_history(limit=1000)
                c_exp, c_del = st.columns(2)
                with c_exp:
                    if all_hist:
                        csv_hist = pd.DataFrame(all_hist).to_csv(index=False).encode("utf-8-sig")
                        st.download_button(
                            "📥 Xuất lịch sử quét (CSV)",
                            data=csv_hist,
                            file_name="scan_history.csv",
                            mime="text/csv",
                            use_container_width=True,
                        )
                with c_del:
                    confirm_clear = st.checkbox(
                        "Tôi chắc chắn muốn xóa toàn bộ lịch sử",
                        key="confirm_clear_history",
                    )
                    if st.button(
                        "🗑️ Xóa toàn bộ lịch sử quét",
                        disabled=not confirm_clear,
                        use_container_width=True,
                    ):
                        clear_scan_history()
                        st.success("Đã xóa toàn bộ lịch sử quét.")
                        st.rerun()

                st.divider()

                # --- PHẦN 2: DUYỆT FEEDBACK BÁO NHẦM ---
                st.markdown("### 🚩 3. Phản hồi báo nhầm từ người dùng")
                fbs = get_feedbacks(limit=200)
                if not fbs:
                    st.info("Chưa có phản hồi nào.")
                else:
                    df_fb = pd.DataFrame(fbs)
                    df_fb["url"] = df_fb["url"].apply(defang_url)
                    st.table(df_fb)
                    csv_fb = pd.DataFrame(fbs).to_csv(index=False).encode("utf-8-sig")
                    st.download_button(
                        "📥 Xuất Feedback (CSV để train lại model)",
                        data=csv_fb,
                        file_name="user_feedbacks.csv",
                        mime="text/csv",
                    )
                    fb_id_del = st.number_input("Nhập ID feedback cần xóa", min_value=1, step=1, key="fb_del_id")
                    if st.button("Xóa feedback này"):
                        delete_feedback(int(fb_id_del))
                        st.success(f"Đã xóa feedback #{int(fb_id_del)}.")
                        st.rerun()

                st.divider()

                # --- PHẦN 3: WHITELIST / BLACKLIST ĐỘNG ---
                st.markdown("### 🛡️ 4. Quản lý Whitelist / Blacklist động")

                # Thêm mới
                with st.form("add_rule_form", clear_on_submit=True):
                    rc1, rc2, rc3 = st.columns([2, 1.2, 2])
                    with rc1:
                        rule_dom = st.text_input("Tên miền mới (vd: vtc.vn, cubet.com)")
                    with rc2:
                        rule_type = st.selectbox("Loại", ["whitelist", "blacklist"])
                    with rc3:
                        rule_note = st.text_input("Ghi chú (không bắt buộc)")
                    if st.form_submit_button("➕ Thêm Rule"):
                        if rule_dom.strip():
                            add_domain_rule(rule_dom, rule_type, rule_note)
                            st.success(f"Đã thêm {rule_dom.strip()} vào {rule_type}.")
                            st.rerun()

                rules_list = get_domain_rules()
                if not rules_list:
                    st.info("Chưa có rule động nào.")
                else:
                    st.table(pd.DataFrame(rules_list))

                    # Sửa hoặc Xóa rule đang có
                    rule_map = {
                        f"#{item['id']} — {item['domain']} ({item['rule_type']})": item
                        for item in rules_list
                    }
                    selected_label = st.selectbox(
                        "Chọn rule để Sửa hoặc Xóa",
                        list(rule_map.keys()),
                        key="select_rule_edit",
                    )
                    selected = rule_map[selected_label]

                    with st.form("edit_rule_form"):
                        ec1, ec2, ec3 = st.columns([2, 1.2, 2])
                        with ec1:
                            new_dom = st.text_input("Tên miền", value=selected["domain"])
                        with ec2:
                            new_type = st.selectbox(
                                "Loại",
                                ["whitelist", "blacklist"],
                                index=0 if selected["rule_type"] == "whitelist" else 1,
                            )
                        with ec3:
                            new_note = st.text_input("Ghi chú", value=selected.get("note") or "")

                        b1, b2 = st.columns(2)
                        with b1:
                            save_edit = st.form_submit_button("💾 Lưu thay đổi", use_container_width=True)
                        with b2:
                            do_delete = st.form_submit_button("🗑️ Xóa rule này", use_container_width=True)

                        if save_edit and new_dom.strip():
                            update_domain_rule(int(selected["id"]), new_dom, new_type, new_note)
                            st.success(f"Đã cập nhật rule #{selected['id']}.")
                            st.rerun()
                        elif do_delete:
                            delete_domain_rule(int(selected["id"]))
                            st.success(f"Đã xóa rule #{selected['id']}.")
                            st.rerun()
            elif pwd:
                st.error("Sai mật khẩu Admin.")
