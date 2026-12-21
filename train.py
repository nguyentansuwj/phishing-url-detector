import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from data_loader import load_and_clean_data, build_feature_matrix

def train_model(csv_path: str = "data/malicious_phish.csv", sample_size: int | None = 100000, test_size: float = 0.2, random_state: int = 42):
    
    print("Đang tải và trích xuất đặc trưng...")
    df_clean = load_and_clean_data(csv_path, sample_size=sample_size)
    X, y = build_feature_matrix(df_clean)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )
    
    print(f"Đang huấn luyện trên {len(X_train)} dòng...")
    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1,  
    )
    model.fit(X_train, y_train)

   
    y_pred = model.predict(X_test)
    print("\n=== KẾT QUẢ ĐÁNH GIÁ ===")
    print(classification_report(y_test, y_pred, target_names=["An toàn (0)", "Độc hại (1)"]))
    print("Ma trận nhầm lẫn (Confusion Matrix):")
    print(confusion_matrix(y_test, y_pred))

   
    joblib.dump(model, "model.joblib")
    print("\nĐã lưu mô hình vào model.joblib!")


if __name__ == "__main__":
    train_model()