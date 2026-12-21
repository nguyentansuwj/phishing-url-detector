import json
import os
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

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
            item["scanned_at"] = item["scanned_at"].strftime("%Y-%m-%d %H:%M:%S")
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
