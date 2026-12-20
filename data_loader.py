import pandas as pd
from features import extract_features

def load_and_clean_data(csv_path: str, sample_size: int | None =10000) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    df = df.dropna(subset=["url", "type"])
    df = df.drop_duplicates(subset=["url"])
    df["label"] = (df["type"] != "benign").astype(int)

    if sample_size is not None and len(df) > sample_size:
        df = df.sample(n=sample_size, random_state=42)

    return df

def build_feature_matrix(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series]:
    
    features_list = [extract_features(str(url)) for url in df["url"]]

    X = pd.DataFrame(features_list)

    y = df["label"].reset_index(drop=True)

    return X, y


if __name__ == "__main__":
    df_clean = load_and_clean_data("data/malicious_phish.csv", sample_size=10000)
    X, y = build_feature_matrix(df_clean)

    print("Kích thước ma trận đặc trưng X:", X.shape)
    print("Số lượng giá trị NaN trong X:", X.isnull().sum().sum())
    print("\nPhân bổ nhãn y (0 = An toàn, 1 = Độc hại):")
    print(y.value_counts())
    print("\n5 dòng đầu của X:")
    print(X.head())