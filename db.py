import json
import os
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

from zoneinfo import ZoneInfo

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
                (url, result_label, level, float(risk_score), signs_json),
            )
            row = cur.fetchone()
            return int(row["id"])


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
            if item.get("scanned_at"):
                item["scanned_at"] = item["scanned_at"].astimezone(VN_TZ).strftime("%Y-%m-%d %H:%M:%S")

        results.append(item)
    return results


def save_feedback(
    url: str,
    predicted_label: str,
    user_expected_label: str,
    note: str = "",
    scan_log_id: int | None = None,
) -> int:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO user_feedbacks (scan_log_id, url, predicted_label, user_expected_label, note)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id;
                """,
                (scan_log_id, url, predicted_label, user_expected_label, note.strip()),
            )
            row = cur.fetchone()
            return int(row["id"])


# --- PHẦN 1: QUẢN LÝ LỊCH SỬ ---
def clear_scan_history() -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM scan_logs;")


# --- PHẦN 2: QUẢN LÝ FEEDBACK ---
def get_feedbacks(limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, url, predicted_label, user_expected_label, note, created_at
                FROM user_feedbacks
                ORDER BY id DESC
                LIMIT %s;
                """,
                (int(limit),),
            )
            rows = cur.fetchall()
    results = []
    for row in rows:
        item = dict(row)
        if item.get("created_at"):
            item["created_at"] = item["created_at"].astimezone(VN_TZ).strftime("%Y-%m-%d %H:%M:%S")

        results.append(item)
    return results


def delete_feedback(feedback_id: int) -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM user_feedbacks WHERE id = %s;", (int(feedback_id),))


# --- PHẦN 3: WHITELIST / BLACKLIST ĐỘNG ---
def add_domain_rule(domain: str, rule_type: str, note: str = "") -> None:
    clean_domain = domain.strip().lower().removeprefix("www.")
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
                (clean_domain, rule_type, note.strip()),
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
    results = []
    for row in rows:
        item = dict(row)
        if item.get("created_at"):
            item["created_at"] = item["created_at"].astimezone(VN_TZ).strftime("%Y-%m-%d %H:%M:%S")

        results.append(item)
    return results


def delete_domain_rule(rule_id: int) -> None:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM domain_rules WHERE id = %s;", (int(rule_id),))
def update_domain_rule(rule_id: int, domain: str, rule_type: str, note: str = "") -> None:
    clean_domain = domain.strip().lower().removeprefix("www.")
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
                (clean_domain, rule_type, note.strip(), int(rule_id)),
            )


# --- PHẦN 4: THỐNG KÊ HỆ THỐNG ---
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
            summary = dict(cur.fetchone() or {})
    return summary
