from features import extract_features, is_gambling_url
from predict import DEFAULT_TRUSTED_DOMAINS, predict_url


def is_trusted_domain(url, _features=None):
    r = predict_url(url, _SafeModel(), custom_whitelist=DEFAULT_TRUSTED_DOMAINS)
    return r["is_trusted"]


def test_gambling_false_positives():
    for url in ("explode.com", "timeslot.io", "bancaixa.es"):
        assert not is_gambling_url(url), f"Báo nhầm cờ bạc: {url}"


def test_gambling_true_positives():
    for url in ("https://kubet77.com", "https://slot88.vip", "http://nhacai88.bet"):
        assert is_gambling_url(url), f"Bỏ sót cờ bạc: {url}"


def test_brand_short_token():
    f = extract_features("https://vibe.com/music")
    assert f["brand_in_domain"] == 0


def test_whitelist_blocks():
    for url in (
        "https://docs.google.com/forms/d/e/1FAIpQLSc/viewform",
        "https://google.com/url?q=http://evil.xyz",
        "https://sites.google.com/view/nhan-qua-vcb/login",
    ):
        assert not is_trusted_domain(url, extract_features(url)), f"Lọt whitelist: {url}"


def test_whitelist_allows_official():
    url = "https://gemini.google.com/app"
    assert is_trusted_domain(url, extract_features(url))


class _SafeModel:
    """Mô hình giả luôn đoán an toàn, để kiểm tra riêng các luật."""

    def predict_proba(self, X):
        return [[0.9, 0.1]]


def test_brand_rule():
    for url in ("https://vietcombank-xacthuc.com/dangnhap", "http://paypa1.com/login"):
        assert predict_url(url, _SafeModel())["level"] == "danger", url


def test_google_redirect_not_trusted():
    for url in (
        "https://google.com/url?q=evil.xyz",
        "https://www.google.com/url?q=evil.xyz",
        "https://google.com.vn/url?q=evil.xyz",
        "https://google.com./url?q=evil.xyz",
        "https://www.google.com/amp/s/evil.xyz",
        "https://l.facebook.com/l.php?u=evil.xyz",
        "https://youtube.com/redirect?q=evil.xyz",
        "https://translate.google.com/translate?u=evil.xyz",
    ):
        assert not is_trusted_domain(url, extract_features(url)), f"Lọt whitelist: {url}"


def test_whitelist_blocks_parser_confusion_and_port():
    for url in (
        "https://evil.com\\@google.com",
        "https://vietcombank-login.com@google.com",
        "https://google.com:8443/phish",
    ):
        assert not is_trusted_domain(url, extract_features(url)), f"Lọt whitelist: {url}"


def test_brand_spoof_across_tlds_and_hyphen_typo():
    for url in (
        "https://vietcombank.online/login",
        "https://vietcombank.net/login",
        "https://paypal.org/login",
        "https://paypal.info/verify",
        "https://momo.co/nhanqua",
        "https://paypa1-login.com/verify",
        "https://vi3tcombank-xacthuc.com",
    ):
        r = predict_url(url, _SafeModel())
        assert r["level"] == "danger" and r["fake_brand"], f"Bỏ lọt giả mạo: {url} -> {r}"


def test_no_false_brand_spoof_on_benign_hosts():
    for url in (
        "https://pineapple.com",
        "https://myblog.github.io/post",
        "https://github.com/nguyentansuwj/phishing-url-detector",
    ):
        r = predict_url(url, _SafeModel())
        assert not r["fake_brand"], f"Báo nhầm giả mạo: {url} -> {r}"


def test_is_trusted_flag():
    assert is_trusted_domain("https://www.google.com/search?q=python")
    assert predict_url("https://example.com", _SafeModel())["is_trusted"] is False


def test_data_loader_dedup_and_conflict(tmp_path):
    from data_loader import load_and_clean_data

    csv = tmp_path / "sample.csv"
    csv.write_text(
        "url,type\n"
        "google.com,benign\n"
        "https://www.google.com/,benign\n"
        "http://conflict.test/a,benign\n"
        "https://www.conflict.test/a,phishing\n"
        "http://bad.test/login,phishing\n",
        encoding="utf-8",
    )
    df = load_and_clean_data(csv, extra_benign_path=None, extra_malicious_path=None)
    assert len(df) == 2
    assert set(df["label"]) == {0, 1}