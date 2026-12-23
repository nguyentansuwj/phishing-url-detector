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
    seed_default_rules,
    set_feedback_status,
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
    admin_password = os.getenv("ADMIN_PASSWORD", "").strip()

    if len(admin_password) < 12:
        st.info("Cần đặt `ADMIN_PASSWORD` dài ít nhất 12 ký tự trên server.")
        return

    ip = client_ip()
    fail_key = f"admin_fail:{ip}"

    if ratelimit.blocked(fail_key, limit=5, window=900):
        st.error("Bạn đã nhập sai mật khẩu quá 5 lần. Vui lòng thử lại sau 15 phút.")
        return

    pwd = st.text_input("Nhập mật khẩu Admin", type="password", key="admin_pwd")
    if not pwd:
        return
    if not hmac.compare_digest(pwd, admin_password):
        ratelimit.record(fail_key)
        if ratelimit.blocked(fail_key, limit=5, window=900):
            st.error("Nhập sai mật khẩu quá 5 lần. Đã tạm khóa trong 15 phút.")
        else:
            st.error("Sai mật khẩu Admin.")
        return

    st.markdown(
        """
        <style>
        /* Làm chữ và khoảng cách các sub-tab Admin bự, dễ bấm hơn */
        button[data-baseweb="tab"] p {
            font-size: 1.05rem !important;
            font-weight: 600 !important;
        }
        button[data-baseweb="tab"] {
            padding: 12px 22px !important;
        }
        /* Thẻ thống kê (Stat Card) */
        .stat-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 16px;
            margin: 12px 0 20px 0;
        }
        .stat-card {
            background: #1d2226;
            border: 1px solid #2d343a;
            border-radius: 14px;
            padding: 22px 20px;
            text-align: center;
        }
        .stat-card .stat-label {
            color: #9ba3ab;
            font-size: 0.95rem;
            font-weight: 600;
            margin-bottom: 8px;
        }
        .stat-card .stat-value {
            color: #f0f6fc;
            font-size: 2.3rem;
            font-weight: 700;
            line-height: 1.1;
        }
        .stat-card .stat-sub {
            margin-top: 6px;
            font-size: 0.9rem;
            color: #9ba3ab;
        }
        .stat-total { border-top: 4px solid #3b82f6; }
        .stat-safe { border-top: 4px solid #22c55e; }
        .stat-warn { border-top: 4px solid #f59e0b; }
        .stat-danger { border-top: 4px solid #ef4444; }
        .stat-safe .stat-value { color: #34d399; }
        .stat-warn .stat-value { color: #fbbf24; }
        .stat-danger .stat-value { color: #f87171; }
        </style>
        """,
        unsafe_allow_html=True,
    )

    # Chia thành 4 tab con để giao diện thoáng, mỗi lần chỉ làm 1 việc
    t_stats, t_hist, t_fb, t_rules = st.tabs(
        ["📊 Thống kê", "🧹 Lịch sử quét", "🚩 Feedback", "🛡️ Whitelist / Blacklist"]
    )

    # ==========================================================
    # 1. THỐNG KÊ HỆ THỐNG
    # ==========================================================
    with t_stats:
        stats = get_scan_stats()
        total = int(stats.get("total") or 0)
        safe_c = int(stats.get("safe_count") or 0)
        warn_c = int(stats.get("warning_count") or 0)
        danger_c = int(stats.get("danger_count") or 0)

        safe_pct = (safe_c / total * 100) if total else 0.0
        warn_pct = (warn_c / total * 100) if total else 0.0
        danger_pct = (danger_c / total * 100) if total else 0.0

        st.markdown(
            f"""
            <div class="stat-grid">
                <div class="stat-card stat-total">
                    <div class="stat-label">📊 Tổng lượt quét</div>
                    <div class="stat-value">{total}</div>
                    <div class="stat-sub">Toàn bộ hệ thống</div>
                </div>
                <div class="stat-card stat-safe">
                    <div class="stat-label">✅ Chưa phát hiện</div>
                    <div class="stat-value">{safe_c}</div>
                    <div class="stat-sub">{safe_pct:.1f}% tổng lượt quét</div>
                </div>
                <div class="stat-card stat-warn">
                    <div class="stat-label">⚠️ Nghi ngờ</div>
                    <div class="stat-value">{warn_c}</div>
                    <div class="stat-sub">{warn_pct:.1f}% tổng lượt quét</div>
                </div>
                <div class="stat-card stat-danger">
                    <div class="stat-label">🚨 Độc hại</div>
                    <div class="stat-value">{danger_c}</div>
                    <div class="stat-sub">{danger_pct:.1f}% tổng lượt quét</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # ==========================================================
    # 2. QUẢN LÝ LỊCH SỬ QUÉT
    # ==========================================================
    with t_hist:
        all_hist = get_scan_history(limit=1000)
        if not all_hist:
            st.info("Chưa có lượt quét nào.")
        else:
            df_hist = pd.DataFrame(all_hist)
            df_hist["url"] = df_hist["url"].apply(defang_fn)
            st.dataframe(df_hist, use_container_width=True, hide_index=True, height=320)

            col_del_sel, col_exp = st.columns([2.2, 1])
            with col_del_sel:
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

            with col_exp:
                st.write("")
                st.write("")
                st.download_button(
                    "📥 Xuất lịch sử (CSV)",
                    data=_to_safe_csv(all_hist),
                    file_name="scan_history.csv",
                    mime="text/csv",
                    use_container_width=True,
                )

            with st.expander("⚠️ Vùng nguy hiểm — Xóa toàn bộ lịch sử"):
                confirm_clear = st.checkbox(
                    "Tôi chắc chắn muốn xóa toàn bộ lịch sử quét",
                    key="confirm_clear_history",
                )
                if st.button("🗑️ Xóa toàn bộ", disabled=not confirm_clear):
                    clear_scan_history()
                    st.success("Đã xóa toàn bộ lịch sử quét.")
                    st.rerun()

    # ==========================================================
    # 3. DUYỆT FEEDBACK BÁO NHẦM
    # ==========================================================
    with t_fb:
        fbs = get_feedbacks(limit=200)
        if not fbs:
            st.info("Chưa có phản hồi nào.")
        else:
            df_fb = pd.DataFrame(fbs)
            df_fb["url"] = df_fb["url"].apply(defang_fn)
            st.dataframe(df_fb, use_container_width=True, hide_index=True, height=300)

            fb_id = st.number_input("ID feedback cần xử lý", min_value=1, step=1, key="fb_action_id")

            c_ok, c_rej, c_del, c_csv = st.columns(4)
            with c_ok:
                if st.button("✅ Duyệt (train)", type="primary", use_container_width=True):
                    set_feedback_status(int(fb_id), "approved")
                    st.success(f"Đã duyệt feedback #{int(fb_id)}.")
                    st.rerun()
            with c_rej:
                if st.button("❌ Từ chối", use_container_width=True):
                    set_feedback_status(int(fb_id), "rejected")
                    st.warning(f"Đã từ chối feedback #{int(fb_id)}.")
                    st.rerun()
            with c_del:
                if st.button("🗑️ Xóa", use_container_width=True):
                    delete_feedback(int(fb_id))
                    st.success(f"Đã xóa feedback #{int(fb_id)}.")
                    st.rerun()
            with c_csv:
                st.download_button(
                    "📥 Xuất CSV",
                    data=_to_safe_csv(fbs),
                    file_name="user_feedbacks.csv",
                    mime="text/csv",
                    use_container_width=True,
                )

    # ==========================================================
    # 4. QUẢN LÝ WHITELIST / BLACKLIST ĐỘNG
    # ==========================================================
    with t_rules:
        top_search, top_seed = st.columns([2.2, 1.3])
        with top_search:
            kw = st.text_input("🔎 Tìm nhanh tên miền", placeholder="Gõ vd: google, sgu, vcb...", key="rule_search")
        with top_seed:
            st.write("")
            st.write("")
            if st.button("🔄 Nạp Whitelist mặc định", use_container_width=True):
                added = seed_default_rules(DEFAULT_TRUSTED_DOMAINS, rule_type="whitelist", note="Mặc định")
                st.success(f"Đã nạp thêm {added} tên miền mặc định.")
                st.rerun()

        rules_list = get_domain_rules()
        if kw.strip():
            q = kw.strip().lower()
            filtered = [x for x in rules_list if q in x["domain"].lower() or q in (x.get("note") or "").lower()]
        else:
            filtered = rules_list

        wl_rows = [x for x in filtered if x["rule_type"] == "whitelist"]
        bl_rows = [x for x in filtered if x["rule_type"] == "blacklist"]

        sub_wl, sub_bl = st.tabs([f"✅ Whitelist ({len(wl_rows)})", f"⛔ Blacklist ({len(bl_rows)})"])
        with sub_wl:
            if not wl_rows:
                st.caption("Không có tên miền nào trong Whitelist.")
            else:
                st.dataframe(pd.DataFrame(wl_rows), use_container_width=True, hide_index=True, height=280)
        with sub_bl:
            if not bl_rows:
                st.caption("Không có tên miền nào trong Blacklist.")
            else:
                st.dataframe(pd.DataFrame(bl_rows), use_container_width=True, hide_index=True, height=280)

        # Gom Thêm và Sửa/Xóa vào 2 expander gọn gàng
        with st.expander("➕ Thêm tên miền mới", expanded=False):
            with st.form("add_rule_form", clear_on_submit=True):
                rc1, rc2, rc3 = st.columns([2, 1.2, 2])
                with rc1:
                    rule_dom = st.text_input("Tên miền (vd: sgu.edu.vn, cubet.com)")
                with rc2:
                    rule_type = st.selectbox("Loại", ["whitelist", "blacklist"])
                with rc3:
                    rule_note = st.text_input("Ghi chú (không bắt buộc)")
                if st.form_submit_button("➕ Thêm Rule", type="primary"):
                    if rule_dom.strip():
                        add_domain_rule(rule_dom, rule_type, rule_note)
                        st.success(f"Đã thêm {rule_dom.strip()} vào {rule_type}.")
                        st.rerun()

        if rules_list:
            with st.expander("✏️ Sửa hoặc Xóa rule hiện có", expanded=False):
                rule_map = {
                    f"#{item['id']} — {item['domain']} ({item['rule_type']})": item
                    for item in rules_list
                }
                selected_label = st.selectbox(
                    "Chọn rule",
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
