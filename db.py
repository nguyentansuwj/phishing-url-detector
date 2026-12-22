import json
import os
from contextlib import contextmanager
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import psycopg
from psycopg.rows import dict_row

from privacy import redact_url

VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://phishing_user:phishing_pass@localhost:5432/phishing_db",
)


@contextmanager
def get_conn():
    conn = psycopg.connect(DATABASE_URL, row_factory=dict_row)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _format_vn_time(dt) -> str:
    if not dt:
        return ""
    return dt.astimezone(VN_TZ).strftime("%Y-%m-%d %H:%M:%S")


def _normalize_domain(raw: str) -> str:
    text = raw.replace("\x00", "").strip().lower()
    if not text:
        return ""
    if "://" in text or "/" in text:
        try:
            text = (urlsplit(text if "://" in text else "http://" + text).hostname or "").lower()
        except ValueError:
            return ""
    return text.rstrip(".").removeprefix("www.")


def init_db() -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_logs (
                    id SERIAL PRIMARY KEY,
                    url TEXT NOT NULL,
                    result_label TEXT NOT NULL,
                    level TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    suspicious_signs TEXT DEFAULT '[]',
                    scanned_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS user_feedbacks (
                    id SERIAL PRIMARY KEY,
                    scan_log_id INTEGER REFERENCES scan_logs(id) ON DELETE SET NULL,
                    url TEXT NOT NULL,
                    predicted_label TEXT NOT NULL,
                    user_expected_label TEXT NOT NULL,
                    note TEXT DEFAULT '',
                    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS domain_rules (
                    id SERIAL PRIMARY KEY,
                    domain TEXT NOT NULL UNIQUE,
                    rule_type TEXT NOT NULL CHECK (rule_type IN ('whitelist', 'blacklist')),
                    note TEXT DEFAULT '',
                    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
    migrate_feedback_status()


def migrate_feedback_status() -> None:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("ALTER TABLE user_feedbacks ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending'")


def set_feedback_status(feedback_id: int, status: str) -> None:
    if status not in ("pending", "approved", "rejected"):
        raise ValueError(status)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("UPDATE user_feedbacks SET status = %s WHERE id = %s", (status, int(feedback_id)))


def get_approved_feedback() -> list[dict]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT url, user_expected_label FROM user_feedbacks WHERE status = 'approved' ORDER BY id")
        return cur.fetchall()


def log_scan(
    url: str,
    result_label: str,
    level: str,
    risk_score: float,
    suspicious_signs: list[str] | None = None,
) -> int:
    signs_json = json.dumps(suspicious_signs or [], ensure_ascii=False)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO scan_logs (url, result_label, level, risk_score, suspicious_signs)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id;
                """,
                (redact_url(url), result_label, level, float(risk_score), signs_json),
            )
            return int(cur.fetchone()["id"])


def get_scan_history(limit: int = 50) -> list[dict]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, url, result_label, level, risk_score, suspicious_signs, scanned_at
                FROM scan_logs
                ORDER BY id DESC
                LIMIT %s;
                """,
                (int(limit),),
            )
            rows = cur.fetchall()

    results = []
    for row in rows:
        item = dict(row)
        try:
            signs = json.loads(item["suspicious_signs"] or "[]")
            item["suspicious_signs"] = ", ".join(signs) if signs else "Không có"
        except (TypeError, json.JSONDecodeError):
            item["suspicious_signs"] = str(item["suspicious_signs"] or "Không có")
        item["scanned_at"] = _format_vn_time(item.get("scanned_at"))
        results.append(item)
    return results


def clear_scan_history() -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM scan_logs;")

def delete_scan_log(scan_id: int) -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM scan_logs WHERE id = %s;", (int(scan_id),))


def save_feedback(
    url: str,
    predicted_label: str,
    user_expected_label: str,
    note: str = "",
    scan_log_id: int | None = None,
) -> int:
    clean_url = redact_url(url)[:2000]
    clean_pred = predicted_label.replace("\x00", "").strip()[:200]
    clean_exp = user_expected_label.replace("\x00", "").strip()[:200]
    clean_note = note.replace("\x00", "").strip()[:500]
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO user_feedbacks (scan_log_id, url, predicted_label, user_expected_label, note)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id;
                """,
                (scan_log_id, clean_url, clean_pred, clean_exp, clean_note),
            )
            return int(cur.fetchone()["id"])


def get_feedbacks(limit: int = 200) -> list[dict]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, url, predicted_label, user_expected_label, note, status, created_at
                FROM user_feedbacks
                ORDER BY id DESC
                LIMIT %s;
                """,
                (int(limit),),
            )
            rows = cur.fetchall()
    return [
        {**dict(row), "created_at": _format_vn_time(row.get("created_at"))}
        for row in rows
    ]


def delete_feedback(feedback_id: int) -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM user_feedbacks WHERE id = %s;", (int(feedback_id),))


def add_domain_rule(domain: str, rule_type: str, note: str = "") -> None:
    clean_domain = _normalize_domain(domain)
    if not clean_domain:
        return
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO domain_rules (domain, rule_type, note)
                VALUES (%s, %s, %s)
                ON CONFLICT (domain) DO UPDATE
                SET rule_type = EXCLUDED.rule_type,
                    note = EXCLUDED.note;
                """,
                (clean_domain, rule_type, note.replace("\x00", "").strip()[:300]),
            )


def update_domain_rule(rule_id: int, domain: str, rule_type: str, note: str = "") -> None:
    clean_domain = _normalize_domain(domain)
    if not clean_domain:
        return
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE domain_rules
                SET domain = %s,
                    rule_type = %s,
                    note = %s
                WHERE id = %s;
                """,
                (clean_domain, rule_type, note.replace("\x00", "").strip()[:300], int(rule_id)),
            )


def get_domain_rules() -> list[dict]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, domain, rule_type, note, created_at
                FROM domain_rules
                ORDER BY id DESC;
                """
            )
            rows = cur.fetchall()
    return [
        {**dict(row), "created_at": _format_vn_time(row.get("created_at"))}
        for row in rows
    ]


def get_rule_sets() -> tuple[set[str], set[str]]:
    """Trả về (whitelist_set, blacklist_set) dùng chung cho cả app.py và api.py."""
    rules = get_domain_rules()
    wl = {x["domain"] for x in rules if x["rule_type"] == "whitelist"}
    bl = {x["domain"] for x in rules if x["rule_type"] == "blacklist"}
    return wl, bl


def delete_domain_rule(rule_id: int) -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM domain_rules WHERE id = %s;", (int(rule_id),))


def seed_default_rules(
    domains: set[str],
    rule_type: str = "whitelist",
    note: str = "Mặc định từ hệ thống",
) -> int:
    if not domains:
        return 0
    inserted = 0
    with get_conn() as conn:
        with conn.cursor() as cur:
            for d in sorted(domains):
                clean = _normalize_domain(d)
                if not clean:
                    continue
                cur.execute(
                    """
                    INSERT INTO domain_rules (domain, rule_type, note)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (domain) DO NOTHING;
                    """,
                    (clean, rule_type, note),
                )
                inserted += cur.rowcount
    return inserted


def get_scan_stats() -> dict:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE level = 'safe') AS safe_count,
                    COUNT(*) FILTER (WHERE level = 'warning') AS warning_count,
                    COUNT(*) FILTER (WHERE level = 'danger') AS danger_count
                FROM scan_logs;
                """
            )
            return dict(cur.fetchone() or {})
"""kiểm tra trùng lặp """
def was_recently_scanned(url: str, seconds: int = 60) -> bool:
    clean_url = url.replace("\x00", "").strip()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT 1
                FROM scan_logs
                WHERE url = %s
                  AND scanned_at >= NOW() - (%s * INTERVAL '1 second')
                LIMIT 1;
                """,
                (clean_url, int(seconds)),
            )
            return cur.fetchone() is not None

