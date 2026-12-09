# FINDING (Checkov): no USER instruction, so the container runs as root (CKV_DOCKER_3).
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["python", "app.py"]
