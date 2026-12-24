import time
from urllib.parse import urlsplit

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

from config import (
    DANGER_THRESHOLD,
    DATA_PATH,
    EXTRA_BENIGN_PATH,
    MODEL_PATH,
    MODEL_TEXT_PATH,
    TINNHIEMMANG_PATH,
    WARNING_THRESHOLD,
)
from data_loader import build_feature_matrix, load_and_clean_data
from features import _TLD, strip_scheme_and_www


def extract_domain_group(url: str) -> str:
    clean = strip_scheme_and_www(str(url).strip())
    try:
        host = (urlsplit("http://" + clean).hostname or "").lower()
    except ValueError:
        return "invalid"
    ext = _TLD(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return host or "unknown"


def evaluate_thresholds(y_true, y_prob, thresholds=(DANGER_THRESHOLD, 0.5, WARNING_THRESHOLD, 0.3)):
    print("\n=== ĐÁNH GIÁ THEO NGƯỠNG (ENSEMBLE: RF + TF-IDF N-GRAM) ===")
    print(f"{'Ngưỡng':<8} | {'Precision':<10} | {'Recall':<10} | {'Báo nhầm (FPR)':<15}")
    print("-" * 52)
    for t in thresholds:
        pred = (y_prob >= t).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        print(f"{t:<8.2f} | {precision:<10.4f} | {recall:<10.4f} | {fpr*100:<14.2f}%")


def print_auc_summary(name: str, y_true, y_prob):
    if len(set(y_true)) < 2:
        return
    roc_auc = roc_auc_score(y_true, y_prob)
    pr_auc = average_precision_score(y_true, y_prob)
    print(f"{name}: ROC-AUC = {roc_auc:.4f} | PR-AUC = {pr_auc:.4f}")


def main():
    t0 = time.time()
    print(f"Đang nạp dữ liệu từ: {DATA_PATH}...")
    df = load_and_clean_data(
        DATA_PATH, 
        extra_benign_path=EXTRA_BENIGN_PATH,
        extra_malicious_path=EXTRA_MALICIOUS_PATH,
        tinnhiemmang_path=TINNHIEMMANG_PATH,
        sample_size=None)
    print(f"Số dòng sau khi làm sạch: {len(df):,}")

    t1 = time.time()
    print("Đang trích xuất 45 đặc trưng URL...")
    X, y = build_feature_matrix(df)
    groups = df["url"].map(extract_domain_group)
    print(f"Hoàn tất trích xuất sau {time.time() - t1:.1f}s | Kích thước X: {X.shape}")

    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=1)
    train_idx, test_idx = next(gss.split(X, y, groups))

    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]

    # 1. Huấn luyện Random Forest (43 đặc trưng lexical)
    print("Đang huấn luyện RandomForestClassifier (chia theo tên miền)...")
    rf = RandomForestClassifier(
        n_estimators=50,
        max_depth=12,
        min_samples_leaf=10,
        random_state=1,
        n_jobs=-1,
    )
    rf.fit(X_train, y_train)
    joblib.dump(rf, MODEL_PATH, compress=3)

    print(f"Đã lưu Random Forest tại: {MODEL_PATH}")

    # 2. Huấn luyện TF-IDF Char N-gram (3,5) + Logistic Regression
    print("Đang huấn luyện TF-IDF Char N-gram + LogisticRegression...")
    text = df["url"].map(lambda u: strip_scheme_and_www(str(u).strip()))
    vec = TfidfVectorizer(
        analyzer="char",
        ngram_range=(3, 5),
        min_df=3,
        max_features=120_000,
        sublinear_tf=True,
    )
    A_train = vec.fit_transform(text.iloc[train_idx])
    A_test = vec.transform(text.iloc[test_idx])

    lr = LogisticRegression(C=5.0, max_iter=300)
    lr.fit(A_train, y_train)
    joblib.dump((vec, lr), MODEL_TEXT_PATH, compress=3)
    print(f"Đã lưu TF-IDF + LR tại: {MODEL_TEXT_PATH}")

    # 3. Đánh giá Ensemble (trung bình xác suất RF và N-gram)
    p_rf = rf.predict_proba(X_test)[:, 1]
    p_text = lr.predict_proba(A_test)[:, 1]
    p_ens = (p_rf + p_text) / 2.0

    print("\n=== TÓM TẮT AUC ===")
    print_auc_summary("Random Forest", y_test, p_rf)
    print_auc_summary("TF-IDF + LR", y_test, p_text)
    print_auc_summary("Ensemble (50/50)", y_test, p_ens)

    print("\n=== KẾT QUẢ RIÊNG: RANDOM FOREST (ngưỡng 0.5) ===")
    print(classification_report(y_test, (p_rf >= 0.5).astype(int), target_names=["An toàn (0)", "Độc hại (1)"]))

    print("\n=== KẾT QUẢ RIÊNG: TF-IDF N-GRAM + LR (ngưỡng 0.5) ===")
    print(classification_report(y_test, (p_text >= 0.5).astype(int), target_names=["An toàn (0)", "Độc hại (1)"]))

    print("\n=== KẾT QUẢ KẾT HỢP: ENSEMBLE RF + N-GRAM (ngưỡng 0.5) ===")
    y_pred = (p_ens >= 0.5).astype(int)
    print(classification_report(y_test, y_pred, target_names=["An toàn (0)", "Độc hại (1)"]))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred, labels=[0, 1]))

    evaluate_thresholds(y_test, p_ens, thresholds=(DANGER_THRESHOLD, 0.5, WARNING_THRESHOLD, 0.3))
    print(f"\nTổng thời gian chạy: {time.time() - t0:.1f}s")


if __name__ == "__main__":
    main()