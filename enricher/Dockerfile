FROM python:3.12.16-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -g 1000 honey && \
    useradd -u 1000 -g honey -M -s /sbin/nologin honey && \
    mkdir -p /app /cache /var/log/enriched /logs/cowrie /logs/http && \
    chown -R honey:honey /app /cache /var/log/enriched /logs/http

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY geoip_db.py analytics.py main.py ./
RUN chown -R honey:honey /app

USER 1000:1000
EXPOSE 8090

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health', timeout=3)" || exit 1

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8090"]
