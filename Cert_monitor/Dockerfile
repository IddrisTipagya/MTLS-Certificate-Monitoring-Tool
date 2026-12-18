FROM python:3.14-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        gcc \
        libffi-dev \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip setuptools wheel && \
    pip install --no-cache-dir -r requirements.txt

# .dockerignore keeps .env, keys and local data out of the image
COPY . /app

RUN useradd -m appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

# At each start:
# 1. make fresh sample certificates, so each keeps its status (healthy,
#    warning, critical, expired) however many days have passed;
# 2. start the web server on $PORT (hosts like Render set it), else 8000.
#    --proxy-headers: trust the host's HTTPS proxy for the real scheme/IP.
CMD ["sh", "-c", "python scripts/generate_sample_certs.py && exec uvicorn src.api.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
