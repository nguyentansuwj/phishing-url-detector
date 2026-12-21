import joblib
import pandas as pd

from features import extract_features


def normalize_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


def predict_url(url: str, model) -> dict:
    clean_url = normalize_url(url)
    feats = extract_features(clean_url)
    X_new = pd.DataFrame([feats])

    pred = model.predict(X_new)[0]
    proba = model.predict_proba(X_new)[0]

    return {
        "url": clean_url,
        "label": "Độc hại (1)" if pred == 1 else "An toàn (0)",
        "confidence_safe": round(float(proba[0]) * 100, 2),
        "confidence_malicious": round(float(proba[1]) * 100, 2),
    }


if __name__ == "__main__":
    print("Đang nạp mô hình model.joblib...")
    model = joblib.load("model.joblib")
    print("=== PHISHING URL DETECTOR (nhập 'exit' để thoát) ===")

    while True:
        user_url = input("\nNhập URL cần kiểm tra: ").strip()
        if user_url.lower() == "exit":
            break
        if not user_url:
            continue

        result = predict_url(user_url, model)
        print(f"-> URL chuẩn hóa: {result['url']}")
        print(f"-> Kết quả: {result['label']}")
        print(
            f"-> Độ tin cậy: An toàn {result['confidence_safe']}% | "
            f"Độc hại {result['confidence_malicious']}%"
        )
