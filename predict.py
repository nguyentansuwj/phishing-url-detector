import joblib
import pandas as pd

from features import extract_features


def predict_url(url: str, model_path: str = "model.joblib") -> dict:

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    model = joblib.load(model_path)


    feats = extract_features(url)
    X_new = pd.DataFrame([feats])

    
    pred = model.predict(X_new)[0]
    proba = model.predict_proba(X_new)[0]

    return {
        "url": url,
        "label": "Độc hại (1)" if pred == 1 else "An toàn (0)",
        "confidence_safe": round(float(proba[0]) * 100, 2),
        "confidence_malicious": round(float(proba[1]) * 100, 2),
    }
if __name__ == "__main__":
    print("=== PHISHING URL DETECTOR (nhập 'exit' để thoát) ===")
    while True:
        user_url = input("\nNhập URL cần kiểm tra: ").strip()
        if user_url.lower() == "exit":
            break
        if not user_url:
            continue

        result = predict_url(user_url)
        print(f"-> Kết quả: {result['label']}")
        print(
            f"-> Độ tin cậy: An toàn {result['confidence_safe']}% | "
            f"Độc hại {result['confidence_malicious']}%"
        )