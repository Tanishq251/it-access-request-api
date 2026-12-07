FROM python:3.12-slim

WORKDIR /app

# Install dependencies first, so this layer is cached when only code changes.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# Run as a normal user, not root.
RUN useradd --create-home appuser && mkdir -p /data && chown appuser /data
USER appuser

ENV ACCESS_DB_PATH=/data/access_requests.db
EXPOSE 8000

CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
