FROM python:3.12.16-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -g 1000 honey && \
    useradd -u 1000 -g honey -M -s /sbin/nologin honey && \
    mkdir -p /app && \
    chown -R honey:honey /app

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY simulate.py .
RUN chown -R honey:honey /app

USER 1000:1000
CMD ["python", "simulate.py"]
