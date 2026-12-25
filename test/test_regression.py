"""Kiểm chứng các lỗi đã nêu. Test API có ghi vào DB, hãy dùng DB thử nghiệm."""
import pytest

from features import is_gambling_url
from predict import DEFAULT_TRUSTED_DOMAINS, predict_url


class SafeModel:
    def predict_proba(self, X):
        return [[0.9, 0.1]]


def check(url):
    return predict_url(url, SafeModel(), custom_whitelist=DEFAULT_TRUSTED_DOMAINS)


@pytest.mark.parametrize("url", [
    "https://evil.com\\@google.com",
    "https://google.com/url?q=http://evil-phish.xyz/login",
    "https://sites.google.com/view/vcb-nhan-qua/login",
    "https://docs.google.com/forms/d/e/abc/viewform",
])
def test_khong_lot_whitelist(url):
    assert not check(url)["is_trusted"]


@pytest.mark.parametrize("url", ["https://google.com", "https://gemini.google.com/app"])
def test_trang_chinh_thuc_van_tin_cay(url):
    assert check(url)["is_trusted"]


def test_rikvip():
    assert is_gambling_url("https://rikvip.com")


@pytest.fixture(scope="module")
def api():
    try:
        import db
        from api import app
        from fastapi.testclient import TestClient
    except Exception as e:
        pytest.skip(f"Thiếu DB, model hoặc httpx: {e}")
    return TestClient(app, raise_server_exceptions=False), db


def _xoa_rule(db, keyword):
    for r in db.get_domain_rules():
        if keyword in r["domain"]:
            db.delete_domain_rule(r["id"])


def test_api_ap_dung_blacklist(api):
    client, db = api
    db.add_domain_rule("regression-bad.com", "blacklist")
    try:
        r = client.post("/predict", json={"url": "http://regression-bad.com/"})
        assert r.json()["level"] == "danger"
    finally:
        _xoa_rule(db, "regression-bad")


def test_rule_duoc_chuan_hoa_ve_ten_mien(api):
    _, db = api
    db.add_domain_rule("https://regression-url.com/x", "blacklist")
    try:
        assert "regression-url.com" in [r["domain"] for r in db.get_domain_rules()]
    finally:
        _xoa_rule(db, "regression-url")


def test_ky_tu_nul_bi_tu_choi(api):
    r = api[0].post("/predict", json={"url": "http://a.com/\x00"})
    assert r.status_code in (400, 422)


def test_scan_log_id_khong_ton_tai(api):
    r = api[0].post("/feedback", json={
        "url": "http://a.com", "predicted_label": "a",
        "user_expected_label": "b", "scan_log_id": 999999999})
    assert r.status_code < 500


@pytest.mark.parametrize("url", [
    "https://google.com//url?q=evil.xyz",
    "https://google.com/%75rl?q=evil.xyz",
    "https://google.com/x/../url?q=evil.xyz",
    "https://l.facebook.com//l.php?u=evil.xyz",
])
def test_duong_dan_bien_the(url):
    assert not check(url)["is_trusted"]


def test_bty_chi_khop_nguyen_tu():
    assert not is_gambling_url("https://docs.python.org/subtypes")
    assert is_gambling_url("https://bty.com")


def test_history_can_khoa(api, monkeypatch):
    monkeypatch.setenv("ADMIN_API_KEY", "khoa-thu")
    client = api[0]
    assert client.get("/history").status_code == 401
    assert client.get("/history", headers={"X-API-Key": "khoa-thu"}).status_code == 200
