# Phishing URL Detector

Hệ thống phát hiện URL lừa đảo và độc hại chạy hoàn toàn **offline** (không truy cập liên kết đích), kết hợp mô hình **Machine Learning Ensemble** (Random Forest + TF-IDF Character n-grams Logistic Regression), cơ sở dữ liệu **PostgreSQL**, REST API bằng **FastAPI**, giao diện web **Streamlit**, và đóng gói bằng **Docker Compose**.

---

## Tính năng chính

- **Phân tích URL offline:** Trích xuất 43 đặc trưng cấu trúc URL (địa chỉ IP, độ dài, ký tự đặc biệt, rút gọn link, TLD rủi ro, từ khóa nhạy cảm, typosquatting giả mạo thương hiệu, hosting miễn phí, dấu hiệu cờ bạc...) mà không gửi bất kỳ request mạng nào đến URL cần kiểm tra.
- **Mô hình Ensemble:** Kết hợp `RandomForestClassifier` (43 đặc trưng thủ công) và `TfidfVectorizer` (character n-gram) + `LogisticRegression` cho độ chính xác cao hơn so với từng mô hình đơn lẻ.
- **Lưu trữ lịch sử & phản hồi (PostgreSQL):**
  - Bảng `scan_logs`: lưu URL, nhãn dự đoán, mức độ rủi ro, điểm xác suất và các dấu hiệu đáng ngờ.
  - Bảng `user_feedbacks`: lưu phản hồi báo nhầm từ người dùng để phục vụ kiểm duyệt và huấn luyện lại mô hình.
- **Bảo mật:**
  - Chống SQL Injection bằng truy vấn tham số hóa (`%s`).
  - Chống XSS / click nhầm link độc hại: lịch sử quét trên web chỉ hiển thị URL dưới dạng văn bản thuần (text-only), không render thành thẻ liên kết.
- **REST API (FastAPI):** Cung cấp các endpoint `GET /health`, `POST /predict`, `GET /history`, `POST /feedback` kèm giao diện tài liệu tương tác Swagger UI.
- **Triển khai Docker:** Chạy đồng thời 3 dịch vụ PostgreSQL (`5432`), API (`8000`) và Web (`8501`) chỉ với một lệnh `docker compose`.

---

## Kết quả mô hình

Huấn luyện trên tập dữ liệu đã làm sạch gồm **712,157 URL** (kết hợp `malicious_phish.csv`, Tranco, báo chí Việt Nam từ `fetch_vn_news.py`, và các nguồn URL độc hại bổ sung từ `build_extra_malicious.py`) theo phương pháp chia tách theo domain (`domain-grouped split`):

| Mô hình | Accuracy | Precision (Malicious) | Recall (Malicious) |
| :--- | :---: | :---: | :---: |
| Random Forest (43 đặc trưng) | 0.80 | 0.76 | 0.60 |
| TF-IDF + Logistic Regression | 0.88 | 0.85 | 0.81 |
| **Ensemble (RF + TF-IDF LR)** | **0.89** | **0.89** | **0.77** |

*(Ở ngưỡng phân loại `0.50`, tỷ lệ dương tính giả — False Positive Rate — của mô hình Ensemble là **5.14%**.)*

---

## Cấu trúc thư mục

```text
phishing-url-detector/
├── app.py                   # Giao diện web Streamlit (cổng 8501)
├── api.py                   # Backend REST API FastAPI (cổng 8000)
├── db.py                    # Quản lý schema và truy vấn PostgreSQL
├── predict.py               # Logic dự đoán và kết hợp mô hình
├── features.py              # Trích xuất 43 đặc trưng cấu trúc URL
├── config.py                # Đường dẫn và cấu hình chung
├── data_loader.py           # Đọc và làm sạch dữ liệu huấn luyện
├── train.py                 # Huấn luyện và lưu model.joblib, model_text.joblib
├── evaluate_holdout.py      # Đánh giá mô hình trên tập holdout
├── fetch_tranco.py          # Thu thập domain sạch từ Tranco
├── fetch_vn_news.py         # Thu thập URL báo chí Việt Nam hợp lệ
├── build_extra_malicious.py # Thu thập thêm dữ liệu URL độc hại
├── test_features.py         # Unit test cho trích xuất đặc trưng
├── test_predict.py          # Unit test cho logic dự đoán
├── Dockerfile               # Đóng gói image Python 3.12-slim
├── docker-compose.yml       # Chạy song song phishing-db, phishing-api, phishing-web
├── .dockerignore            # Loại trừ file tạm/venv khi build Docker
├── requirements.txt         # Danh sách thư viện Python (bao gồm psycopg[binary], fastapi, uvicorn)
├── model.joblib             # Mô hình Random Forest đã huấn luyện
└── model_text.joblib        # Mô hình TF-IDF + Logistic Regression đã huấn luyện
```

## Hướng dẫn chạy

### Cách 1: Chạy bằng Docker Compose (Khuyên dùng)

```bash
sudo docker compose up -d --build
```

Docker sẽ tự khởi động 3 container:
- **`phishing-db`** (PostgreSQL 16) — tự tạo bảng `scan_logs` và `user_feedbacks`
- **`phishing-api`** (FastAPI) — `http://localhost:8000/docs`
- **`phishing-web`** (Streamlit) — `http://localhost:8501`

Các lệnh quản lý thường dùng:
```bash
sudo docker ps                    # Kiểm tra container đang chạy
sudo docker compose logs -f       # Xem log trực tiếp
sudo docker compose down          # Tắt và gỡ container
sudo docker compose up -d         # Bật lại (không cần build lại)
```

Kiểm tra nhanh dữ liệu trong PostgreSQL:
```bash
sudo docker exec -it phishing-db psql -U phishing_user -d phishing_db \
  -c "SELECT id, url, result_label FROM scan_logs ORDER BY id DESC LIMIT 5;"
```

### Cách 2: Chạy trực tiếp trên máy (Virtual Environment)

Đảm bảo có PostgreSQL đang chạy và thiết lập biến môi trường `DATABASE_URL` (mặc định: `postgresql://phishing_user:phishing_pass@localhost:5432/phishing_db`).

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

- **Chạy giao diện Web:**
  ```bash
  streamlit run app.py
  ```
- **Chạy REST API (mở thêm terminal khác):**
  ```bash
  uvicorn api:app --reload --port 8000
  ```

---

## Các endpoint API chính

| Method | Endpoint | Mô tả |
| :--- | :--- | :--- |
| `GET` | `/health` | Kiểm tra trạng thái hoạt động của API |
| `POST` | `/predict` | Phân tích URL và lưu kết quả vào `scan_logs` |
| `GET` | `/history?limit=50` | Lấy danh sách lịch sử các URL đã quét |
| `POST` | `/feedback` | Gửi phản hồi báo nhầm vào `user_feedbacks` |

Ví dụ gọi `POST /predict`:

```bash
curl -X POST http://localhost:8000/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypa1.com/login"}'
```

---

## Kiểm thử & Huấn luyện lại

- **Chạy unit test:**
  ```bash
  pytest
  ```
- **Huấn luyện lại mô hình** (yêu cầu có file dữ liệu trong thư mục `data/`):
  ```bash
  python train.py
  ```
