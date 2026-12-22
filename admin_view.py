import hmac
import os

import pandas as pd
import streamlit as st

import ratelimit
from client_ip import client_ip

from db import (
    add_domain_rule,
    clear_scan_history,
    delete_domain_rule,
    delete_feedback,
    delete_scan_log,
    get_domain_rules,
    get_feedbacks,
    get_scan_history,
    get_scan_stats,
    set_feedback_status,
    seed_default_rules,
    update_domain_rule,
)
from predict import DEFAULT_TRUSTED_DOMAINS


def _safe_csv_cell(val) -> str:
    """Chống Excel Formula Injection khi xuất CSV."""
    s = str(val) if val is not None else ""
    return "'" + s if s and s[0] in ("=", "+", "-", "@", "\t", "\r") else s


def _to_safe_csv(records: list[dict]) -> bytes:
    df = pd.DataFrame(records).map(_safe_csv_cell)
    return df.to_csv(index=False).encode("utf-8-sig")


def render_admin_dashboard(defang_fn) -> None:
    st.subheader("🔒 Bảng điều khiển Quản trị viên")
    admin_password = os.getenv("ADMIN_PASSWORD", "")

    if len(admin_password) < 12:
        st.info("Cần đặt `ADMIN_PASSWORD` dài ít nhất 12 ký tự trên server.")
        return

    pwd = st.text_input("Nhập mật khẩu Admin", type="password", key="admin_pwd")
    if not pwd:
        return
    key = f"admin:{client_ip()}"
    if not st.session_state.get("is_admin"):
        if ratelimit.blocked(key, 5, 900) or ratelimit.blocked("admin:all", 50, 900):
            st.error("Sai quá nhiều lần. Thử lại sau 15 phút.")
            return
    if not hmac.compare_digest(pwd.encode(), admin_password.encode()):
        st.session_state["is_admin"] = False
        if st.session_state.get("last_wrong") != pwd:
            st.session_state["last_wrong"] = pwd
            ratelimit.record(key)
            ratelimit.record("admin:all")
        st.error("Sai mật khẩu Admin.")
        return
    st.session_state["is_admin"] = True

    st.success("Đã xác thực quyền Admin.")

    # --- 1. THỐNG KÊ HỆ THỐNG ---
    st.markdown("### 📊 1. Thống kê hệ thống")
    stats = get_scan_stats()
    total = int(stats.get("total") or 0)
    safe_c = int(stats.get("safe_count") or 0)
    warn_c = int(stats.get("warning_count") or 0)
    danger_c = int(stats.get("danger_count") or 0)

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Tổng lượt quét", total)
    m2.metric("Chưa phát hiện", f"{safe_c} ({(safe_c / total * 100) if total else 0:.1f}%)")
    m3.metric("Nghi ngờ", f"{warn_c} ({(warn_c / total * 100) if total else 0:.1f}%)")
    m4.metric("Độc hại", f"{danger_c} ({(danger_c / total * 100) if total else 0:.1f}%)")

    st.divider()

    # --- 2. QUẢN LÝ LỊCH SỬ QUÉT ---
    st.markdown("### 🧹 2. Quản lý lịch sử quét")
    all_hist = get_scan_history(limit=1000)
    if all_hist:
        df_hist = pd.DataFrame(all_hist)
        df_hist["url"] = df_hist["url"].apply(defang_fn)
        st.dataframe(df_hist, use_container_width=True, hide_index=True)

        # Chọn xóa từng dòng hoặc nhiều dòng rác cùng lúc
        hist_map = {
            f"#{row['id']} — {defang_fn(row['url'])} ({row['scanned_at']})": row["id"]
            for row in all_hist
        }
        selected_hist_ids = st.multiselect(
            "Chọn các lượt quét muốn xóa",
            options=list(hist_map.keys()),
            key="delete_selected_scans",
        )
        if st.button("🗑️ Xóa các lượt quét đã chọn", disabled=not selected_hist_ids):
            for label in selected_hist_ids:
                delete_scan_log(int(hist_map[label]))
            st.success(f"Đã xóa {len(selected_hist_ids)} lượt quét.")
            st.rerun()

    c_exp, c_del = st.columns(2)
    with c_exp:
        if all_hist:
            st.download_button(
                "📥 Xuất lịch sử quét (CSV)",
                data=_to_safe_csv(all_hist),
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

    # --- 3. DUYỆT FEEDBACK BÁO NHẦM ---
    st.markdown("### 🚩 3. Phản hồi báo nhầm từ người dùng")
    fbs = get_feedbacks(limit=200)
    if not fbs:
        st.info("Chưa có phản hồi nào.")
    else:
        df_fb = pd.DataFrame(fbs)
        df_fb["url"] = df_fb["url"].apply(defang_fn)
        st.dataframe(df_fb, use_container_width=True, hide_index=True)

        st.download_button(
            "📥 Xuất Feedback (CSV để train lại model)",
            data=_to_safe_csv(fbs),
            file_name="user_feedbacks.csv",
            mime="text/csv",
        )
        review_id = st.number_input("ID feedback cần duyệt", min_value=1, step=1, key="fb_review_id")
        ok_col, no_col = st.columns(2)
        if ok_col.button("✅ Duyệt (đưa vào dữ liệu train)"):
            set_feedback_status(int(review_id), "approved")
            st.rerun()
        if no_col.button("❌ Từ chối"):
            set_feedback_status(int(review_id), "rejected")
            st.rerun()

        fb_id_del = st.number_input("Nhập ID feedback cần xóa", min_value=1, step=1, key="fb_del_id")
        if st.button("Xóa feedback này"):
            delete_feedback(int(fb_id_del))
            st.success(f"Đã xóa feedback #{int(fb_id_del)}.")
            st.rerun()

    st.divider()

    # --- 4. QUẢN LÝ WHITELIST / BLACKLIST ĐỘNG ---
    st.markdown("### 🛡️ 4. Quản lý Whitelist / Blacklist động")

    if st.button("🔄 Nạp toàn bộ Whitelist mặc định từ hệ thống vào DB"):
        added = seed_default_rules(DEFAULT_TRUSTED_DOMAINS, rule_type="whitelist", note="Mặc định")
        st.success(f"Đã nạp thêm {added} tên miền mặc định vào danh sách quản lý.")
        st.rerun()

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
        return

    df_rules = pd.DataFrame(rules_list)
    wl_df = df_rules[df_rules["rule_type"] == "whitelist"]
    bl_df = df_rules[df_rules["rule_type"] == "blacklist"]

    st.markdown(f"**✅ Danh sách Whitelist ({len(wl_df)} tên miền)**")
    if wl_df.empty:
        st.caption("Chưa có tên miền nào trong Whitelist.")
    else:
        st.dataframe(wl_df, use_container_width=True, hide_index=True)

    st.markdown(f"**⛔ Danh sách Blacklist ({len(bl_df)} tên miền)**")
    if bl_df.empty:
        st.caption("Chưa có tên miền nào trong Blacklist.")
    else:
        st.dataframe(bl_df, use_container_width=True, hide_index=True)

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
