FROM python:3.12.16-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -g 1000 honey && \
    useradd -u 1000 -g honey -M -s /sbin/nologin honey && \
    mkdir -p /app /config && \
    chown -R honey:honey /app /config

WORKDIR /app
RUN pip install --no-cache-dir requests==2.32.3
COPY provision_kibana.py /app/provision_kibana.py
RUN chown -R honey:honey /app

USER 1000:1000
CMD ["python", "/app/provision_kibana.py"]
