from features import extract_features

def test_safe_url():
    url = "https://www.example.com"
    features = extract_features(url)
    assert features["url_length"] == len(url)
    assert features["num_dots"] == 2
    assert features["num_hyphens"] == 0
    assert features["num_underscores"] == 0
    assert features["num_slashes"] == 2
    assert features["num_questionmarks"] == 0
    assert features["num_ampersands"] == 0
    assert features["num_equals"] == 0
    assert features["has_suspicious_word"] == 0
    assert features["has_ip_address"] == 0
    assert features["is_shortened_url"] == 0
    assert features["query_params_count"] == 0

def test_shortened_url():
    f = extract_features("https://bit.ly/3xYzAbC")
    assert f["is_shortened_url"] == 1


def test_special_chars_count():
    f = extract_features("https://vietcombank-login_secure.com/a/b?x=1&y=2")
    assert f["num_hyphens"] == 1
    assert f["num_underscores"] == 1
    assert f["has_suspicious_word"] == 1
    assert f["query_params_count"] == 2
