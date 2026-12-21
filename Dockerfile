FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && curl -fSL -o /app/model.joblib \
       https://github.com/nguyentansuwj/phishing-url-detector/releases/download/v1.0-models/model.joblib \
    && curl -fSL -o /app/model_text.joblib \
       https://github.com/nguyentansuwj/phishing-url-detector/releases/download/v1.0-models/model_text.joblib \
    && rm -rf /var/lib/apt/lists/*

EXPOSE 8000 8501

CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.port=8501"]
