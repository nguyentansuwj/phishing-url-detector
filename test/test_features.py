from features import extract_features


def test_safe_url_normalization():
    f1 = extract_features("google.com")
    f2 = extract_features("https://www.google.com/")
    assert f1["url_length"] == f2["url_length"]
    assert f1["num_slashes"] == f2["num_slashes"]
    assert f1["has_ip_address"] == 0
    assert f1["is_typosquatting"] == 0


def test_shortened_url():
    feats = extract_features("http://bit.ly/3xYz")
    assert feats["is_shortened_url"] == 1


def test_special_chars():
    feats = extract_features("http://example.com/a/b?x=1&y=2")
    assert feats["num_questionmarks"] == 1
    assert feats["num_equals"] == 2
    assert feats["num_ampersands"] == 1
    assert feats["query_params_count"] == 2


def test_ip_address():
    feats = extract_features("http://192.168.1.1/login")
    assert feats["has_ip_address"] == 1
    assert feats["has_suspicious_word"] == 1


def test_typosquatting():
    for url in (
        "http://paypa1.com/login",
        "https://paypa1-login.com/verify",
        "https://vi3tcombank-xacthuc.com",
        "https://payp4l.com/account",
    ):
        assert extract_features(url)["is_typosquatting"] == 1, url


def test_brand_feature_no_substring_false_positives():
    assert extract_features("https://pineapple.com")["brand_in_domain"] == 0
    assert extract_features("https://zalopay.vn")["brand_in_domain"] == 0
    assert extract_features("https://apply.example.com")["is_typosquatting"] == 0