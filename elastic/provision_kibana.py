"""One-shot initializer for Elasticsearch index template and Kibana dashboard."""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from pathlib import Path

import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("honeytrap.provision")

ES_URL = os.getenv("ELASTICSEARCH_URL", "http://elasticsearch:9200").rstrip("/")
KIBANA_URL = os.getenv("KIBANA_URL", "http://kibana:5601").rstrip("/")
TEMPLATE_PATH = Path(os.getenv("TEMPLATE_PATH", "/config/index-template.json"))
DASHBOARD_PATH = Path(os.getenv("DASHBOARD_PATH", "/config/dashboard.ndjson"))


def wait_for_service(url: str, name: str, timeout: int = 180) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            resp = requests.get(url, timeout=5)
            if resp.status_code == 200:
                logger.info("%s is ready (%s)", name, url)
                return
        except Exception:
            pass
        time.sleep(3)
    raise RuntimeError(f"Timed out waiting for {name} at {url}")


def install_index_template() -> None:
    payload = json.loads(TEMPLATE_PATH.read_text(encoding="utf-8"))
    resp = requests.put(
        f"{ES_URL}/_index_template/honeytrap-events",
        json=payload,
        headers={"Content-Type": "application/json"},
        timeout=15,
    )
    resp.raise_for_status()
    logger.info("Installed Elasticsearch index template 'honeytrap-events': %s", resp.json())


def wait_for_kibana_available(timeout: int = 180) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            resp = requests.get(f"{KIBANA_URL}/api/status", timeout=5)
            if resp.status_code == 200:
                level = resp.json().get("status", {}).get("overall", {}).get("level")
                if level == "available":
                    logger.info("Kibana status is 'available'")
                    return
        except Exception:
            pass
        time.sleep(4)
    raise RuntimeError("Timed out waiting for Kibana to become available")


def import_kibana_dashboard() -> None:
    with DASHBOARD_PATH.open("rb") as fh:
        resp = requests.post(
            f"{KIBANA_URL}/api/saved_objects/_import?overwrite=true",
            headers={"kbn-xsrf": "true"},
            files={"file": ("dashboard.ndjson", fh, "application/ndjson")},
            timeout=30,
        )
    resp.raise_for_status()
    result = resp.json()
    logger.info("Kibana saved objects import result: %s", result)
    if not result.get("success", False):
        raise RuntimeError(f"Kibana saved objects import reported errors: {result}")

    # Set default data view so Discover opens honeytrap-events* automatically
    requests.post(
        f"{KIBANA_URL}/api/kibana/settings/defaultIndex",
        headers={"kbn-xsrf": "true", "Content-Type": "application/json"},
        json={"value": "honeytrap-events-dataview"},
        timeout=10,
    )


def main() -> int:
    wait_for_service(f"{ES_URL}/_cluster/health", "Elasticsearch")
    install_index_template()
    wait_for_kibana_available()
    import_kibana_dashboard()
    logger.info("Provisioning completed successfully.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
