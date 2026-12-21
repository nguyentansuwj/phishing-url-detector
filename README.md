# 🛡️ Phishing URL Detector

Phát hiện URL độc hại chỉ từ chuỗi URL, không truy cập link đích. Giao diện web bằng **Streamlit**.

## Cách hoạt động
1. **Whitelist:** tên miền chính thức của các thương hiệu (trừ link chuyển hướng và nền tảng cho người dùng tự đăng nội dung).
2. **Mô hình:** trung bình xác suất của Random Forest (43 đặc trưng) và TF-IDF n-gram ký tự + Logistic Regression.
3. **Luật bổ sung:** giả mạo thương hiệu, cảnh báo cờ bạc.

Ngưỡng: từ 70% là "Độc hại", từ 40% là "Nghi ngờ".

## Cách chạy
```bash
source venv/bin/activate
pip install -r requirements.txt

# Chuẩn bị dữ liệu (cần data/malicious_phish.csv)
python3 fetch_tranco.py
python3 fetch_vn_news.py
python3 build_extra_malicious.py   # cần data/openphish.txt hoặc data/urlhaus.txt

python3 train.py          # tạo model.joblib và model_text.joblib
python3 -m pytest
streamlit run app.py
```

## Đánh giá
Tập test được chia theo tên miền. Điền bảng sau từ kết quả của `train.py`:

| Ngưỡng | Precision | Recall | Báo nhầm |
|---|---|---|---|
| 0.5 | | | |
| 0.4 | | | |
| 0.3 | | | |

Các số trên chỉ đo mô hình, chưa gồm whitelist và luật bổ sung.

## Giới hạn
- Chỉ nhìn URL nên không biết nội dung trang, có thể bỏ lọt hoặc báo nhầm.
- Kết quả "An toàn" không phải là bảo đảm.