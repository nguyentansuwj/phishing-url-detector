from features import extract_features, is_gambling_url
from predict import is_trusted_domain, predict_url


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
    url = "https://google.com/url?q=evil.xyz"
    assert not is_trusted_domain(url, extract_features(url))