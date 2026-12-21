import joblib
import streamlit as st

from predict import predict_url

# Cấu hình trang web
st.set_page_config(page_title="Phishing URL Detector", page_icon="🛡️", layout="centered")


@st.cache_resource
def load_model():
    """Nạp model.joblib đúng 1 lần duy nhất và giữ trong bộ nhớ đệm."""
    return joblib.load("model.joblib")


model = load_model()

st.title("🛡️ Phishing URL Detector")
st.write("Nhập một đường link (URL) bên dưới để kiểm tra xem nó **An toàn** hay có dấu hiệu **Độc hại**.")

user_url = st.text_input("Đường dẫn URL:", placeholder="Ví dụ: https://www.google.com hoặc http://192.168.1.1/login")

if st.button("Kiểm tra ngay", type="primary"):
    if not user_url.strip():
        st.warning("Bạn chưa nhập đường link nào cả.")
    else:
        result = predict_url(user_url, model)

        st.subheader("Kết quả phân tích")
        st.write(f"**URL đã chuẩn hóa:** `{result['url']}`")

        if result["label"] == "Độc hại (1)":
            st.error(f"⚠️ Cảnh báo: **{result['label']}**")
        else:
            st.success(f"✅ Đánh giá: **{result['label']}**")

        col1, col2 = st.columns(2)
        col1.metric("Độ tin cậy: An toàn", f"{result['confidence_safe']}%")
        col2.metric("Độ tin cậy: Độc hại", f"{result['confidence_malicious']}%")

        st.progress(result["confidence_malicious"] / 100)

