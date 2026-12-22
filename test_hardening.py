import pandas as pd
import pytest

import intel
import ratelimit
from data_loader import load_and_clean_data
from predict import predict_url
from privacy import redact_url


class Model:
    def __init__(self, p):
        self.p = p

    def predict_proba(self, X):
        return [[1 - self.p, self.p]]


@pytest.fixture(autouse=True)
def intel_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(intel, "INTEL_DIR", tmp_path)
    (tmp_path / "threat_urls.txt").write_text("http://bad.example/Login\n")
    (tmp_path / "popular_domains.txt").write_text("python.org\ngoogle.com\npaypal.com\n")


def test_redact():
    assert redact_url("https://u:p@a.com/x?token=1#f") == "https://a.com/x"
    assert redact_url("a.com/x?token=1") == "a.com/x"


def test_threat_feed():
    assert predict_url("https://www.bad.example/Login", Model(0.0))["level"] == "danger"
    assert predict_url("https://bad.example/other", Model(0.0))["level"] == "safe"


@pytest.mark.parametrize("url,p,level", [
    ("https://docs.python.org/3/", 0.9, "warning"),
    ("https://docs.python.org/3/", 0.5, "safe"),
    ("https://docs.google.com/forms/x", 0.9, "danger"),
    ("https://python.org/x.exe", 0.9, "danger"),
    ("https://python.org:8443/", 0.9, "danger"),
    ("https://unknown-site.example/", 0.9, "danger"),
])
def test_popular_domain(url, p, level):
    assert predict_url(url, Model(p))["level"] == level


def test_safe_label():
    assert predict_url("https://example.com", Model(0.0))["label"] == "Chưa phát hiện dấu hiệu nguy hiểm"


def test_rate_limit():
    ratelimit.reset()
    assert [ratelimit.allow("k", 2, 60) for _ in range(3)] == [True, True, False]


def test_feedback_overrides(tmp_path):
    main, fb = tmp_path / "m.csv", tmp_path / "f.csv"
    main.write_text("url,type\na.com/x,phishing\n")
    fb.write_text("url,type\nhttps://a.com/x,benign\n")
    df = load_and_clean_data(main, extra_malicious_path=None, feedback_path=fb)
    assert df["label"].tolist() == [0]


def test_api_redacts_and_limits():
    try:
        import db
        from api import app
        from fastapi.testclient import TestClient
    except Exception as e:
        pytest.skip(str(e))
    ratelimit.reset()
    client = TestClient(app)
    client.post("/predict", json={"url": "https://redact.example/a?token=secret"})
    assert db.get_scan_history(1)[0]["url"] == "https://redact.example/a"
    codes = [client.post("/predict", json={"url": "a.com"}).status_code for _ in range(31)]
    assert codes[-1] == 429
    ratelimit.reset()
