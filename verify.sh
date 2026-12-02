#!/usr/bin/env bash
set -euo pipefail

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

ES_PORT="${ES_PORT:-9200}"
KIBANA_PORT="${KIBANA_PORT:-5601}"
ES_URL="http://127.0.0.1:${ES_PORT}"
KIBANA_URL="http://127.0.0.1:${KIBANA_PORT}"

PYTHON_BIN="python3"
if ! "$PYTHON_BIN" --version >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

echo "[1/6] Ensuring HoneyTrap stack is running..."
docker compose up -d

echo "[2/6] Waiting for Elasticsearch, Kibana, Enricher, and Honeypots..."
for i in $(seq 1 60); do
  if curl -sf "${ES_URL}/_cluster/health" >/dev/null 2>&1 && \
     curl -sf "${KIBANA_URL}/api/status" | grep -q '"level":"available"' && \
     curl -sf "http://127.0.0.1:8080/health" >/dev/null 2>&1 && \
     curl -sf "http://127.0.0.1:8090/health" >/dev/null 2>&1; then
    echo "Core services are healthy."
    break
  fi
  if [ "$i" -eq 60 ]; then
    echo "ERROR: Timed out waiting for services to become healthy." >&2
    docker compose ps
    exit 1
  fi
  sleep 4
done

echo "[3/6] Running one deterministic attack simulation wave..."
docker compose exec -T attacker-simulator python simulate.py --once

echo "[4/6] Waiting for enriched Cowrie + HTTP events to reach Elasticsearch..."
for i in $(seq 1 30); do
  if "$PYTHON_BIN" - <<PYEOF
import json, sys, urllib.request
url = "${ES_URL}/honeytrap-events*/_search"
req = urllib.request.Request(
    url,
    data=json.dumps({"size": 200, "query": {"match_all": {}}}).encode(),
    headers={"Content-Type": "application/json"},
)
try:
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode())
except Exception:
    sys.exit(1)

hits = [h["_source"] for h in data.get("hits", {}).get("hits", [])]
honeypots = {h.get("honeypot") for h in hits}
if "cowrie-ssh" not in honeypots or "http-honeypot" not in honeypots:
    sys.exit(1)

enriched_ok = any(
    h.get("country") and h.get("asn") and h.get("reputation") and h.get("mitre_technique_ids")
    for h in hits
)
if not enriched_ok:
    sys.exit(1)

print(f"Verified {len(hits)} events in Elasticsearch across honeypots: {sorted(honeypots)}")
PYEOF
  then
    break
  fi
  if [ "$i" -eq 30 ]; then
    echo "ERROR: Expected enriched Cowrie + HTTP events did not appear in Elasticsearch." >&2
    exit 1
  fi
  sleep 3
done

echo "[5/6] Verifying Kibana dashboard and session replay endpoint..."
curl -sf -H "kbn-xsrf: true" "${KIBANA_URL}/api/saved_objects/dashboard/honeytrap-soc-dashboard" | grep -q "HoneyTrap Threat Intelligence SOC"
echo "Kibana dashboard 'honeytrap-soc-dashboard' verified."

SESSION_ID=$("$PYTHON_BIN" - <<PYEOF
import json, urllib.request
req = urllib.request.Request(
    "${ES_URL}/honeytrap-events*/_search",
    data=json.dumps({"size": 1, "query": {"exists": {"field": "session_id"}}}).encode(),
    headers={"Content-Type": "application/json"},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    hits = json.loads(resp.read().decode()).get("hits", {}).get("hits", [])
print(hits[0]["_source"]["session_id"] if hits else "")
PYEOF
)
if [ -n "$SESSION_ID" ]; then
  curl -sf "http://127.0.0.1:8090/replay/${SESSION_ID}" | grep -q "$SESSION_ID"
  echo "Session replay verified for session_id=${SESSION_ID}."
fi

echo "[6/6] Generating Threat Intelligence Reports (Markdown + PDF)..."
"$PYTHON_BIN" report.py --es-url "${ES_URL}" --out-dir ./reports --format both
test -s ./reports/latest_report.md
test -s ./reports/latest_report.pdf
head -c 4 ./reports/latest_report.pdf | grep -q "%PDF"

echo "PASS: HoneyTrap end-to-end verification succeeded!"
