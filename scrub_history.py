"""Chạy MỘT lần: xóa query/fragment khỏi URL đã lưu trước đây."""
from db import get_conn, init_db
from privacy import redact_url

init_db()
with get_conn() as conn, conn.cursor() as cur:
    for table in ("scan_logs", "user_feedbacks"):
        cur.execute(f"SELECT id, url FROM {table}")
        changed = [(redact_url(r["url"]), r["id"]) for r in cur.fetchall() if redact_url(r["url"]) != r["url"]]
        cur.executemany(f"UPDATE {table} SET url = %s WHERE id = %s", changed)
        print(f"{table}: đã sửa {len(changed)} dòng")
