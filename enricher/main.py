"""HoneyTrap Enrichment Service & Session Replay Viewer.

Tails Cowrie JSON logs and HTTP honeypot JSONL logs, enriches events with GeoIP,
rDNS, AbuseIPDB reputation, behavioral pattern detection, and MITRE ATT&CK mapping,
writes normalized events to `/var/log/enriched/events.jsonl` for Filebeat, and
serves a local-only session replay endpoint on port 8090.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import html
import json
import logging
import os
import threading
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List

import uvicorn
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from analytics import (
    PatternDetector,
    build_event_id,
    map_mitre_attack,
    normalize_cowrie_event,
    normalize_http_event,
)
from geoip_db import EnrichmentClient, is_private_or_reserved, resolve_simulated_ip

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("honeytrap.enricher")

COWRIE_LOG_PATH = Path(os.getenv("COWRIE_LOG_PATH", "/logs/cowrie/cowrie.json"))
HTTP_LOG_PATH = Path(os.getenv("HTTP_LOG_PATH", "/logs/http/http.jsonl"))
ENRICHED_OUT_PATH = Path(os.getenv("ENRICHED_LOG_PATH", "/var/log/enriched/events.jsonl"))
OFFSETS_PATH = Path(os.getenv("OFFSETS_PATH", "/cache/offsets.json"))
SIMULATION_MODE = os.getenv("SIMULATION_MODE", "true").lower() == "true"

_STOP_EVENT = threading.Event()


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    pipeline = LogPipeline()
    thread = threading.Thread(target=_background_loop, args=(pipeline,), daemon=True)
    thread.start()
    try:
        yield
    finally:
        _STOP_EVENT.set()


app = FastAPI(
    title="HoneyTrap Enricher & Session Replay",
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)


class LogPipeline:
    """Continuously tails honeypot JSONL files and produces enriched normalized events."""

    def __init__(
        self,
        cowrie_path: Path = COWRIE_LOG_PATH,
        http_path: Path = HTTP_LOG_PATH,
        out_path: Path = ENRICHED_OUT_PATH,
        offsets_path: Path = OFFSETS_PATH,
        simulation_mode: bool = SIMULATION_MODE,
        enrichment_client: EnrichmentClient | None = None,
    ) -> None:
        self.cowrie_path = cowrie_path
        self.http_path = http_path
        self.out_path = out_path
        self.offsets_path = offsets_path
        self.simulation_mode = simulation_mode
        self.enrichment_client = enrichment_client or EnrichmentClient()
        self.detector = PatternDetector()
        self.offsets = self._load_offsets()
        self._out_lock = threading.Lock()

    def _load_offsets(self) -> Dict[str, int]:
        if self.offsets_path.exists():
            try:
                return json.loads(self.offsets_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"cowrie": 0, "http": 0}

    def _save_offsets(self) -> None:
        self.offsets_path.parent.mkdir(parents=True, exist_ok=True)
        self.offsets_path.write_text(json.dumps(self.offsets), encoding="utf-8")

    def enrich_record(self, canonical: Dict[str, Any]) -> Dict[str, Any]:
        raw_ip = canonical["raw_src_ip"]
        simulated = False
        effective_ip = raw_ip

        if self.simulation_mode and is_private_or_reserved(raw_ip):
            effective_ip = resolve_simulated_ip(raw_ip, canonical.get("session_id"))
            simulated = True
        elif self.simulation_mode and canonical.get("honeypot") == "http-honeypot":
            simulated = True

        intel = self.enrichment_client.enrich_ip(effective_ip)
        dt_ts = canonical["@timestamp"]
        from analytics import parse_iso_timestamp  # local import avoids circular clutter

        detections = self.detector.evaluate(
            src_ip=effective_ip,
            session_id=canonical.get("session_id"),
            ts=parse_iso_timestamp(dt_ts),
            username=canonical.get("username"),
            password=canonical.get("password"),
            command=canonical.get("command"),
        )
        mitre = map_mitre_attack(canonical["event_type"], canonical.get("command"))

        enriched = {
            **canonical,
            "event_id": build_event_id(canonical),
            "src_ip": effective_ip,
            "country": intel["country"],
            "country_code": intel["country_code"],
            "city": intel["city"],
            "asn": intel["asn"],
            "asn_number": intel["asn_number"],
            "rdns": intel["rdns"],
            "geoip": intel["geoip"],
            "reputation": intel["reputation"],
            "detections": detections,
            "mitre_attack": mitre,
            "mitre_technique_ids": [m["technique_id"] for m in mitre],
            "mitre_technique_names": [f"{m['technique_id']} - {m['technique_name']}" for m in mitre],
            "simulated": simulated,
        }
        return enriched

    def process_available(self) -> int:
        """Read any newly appended lines from Cowrie and HTTP logs and emit enriched events."""
        count = 0
        count += self._tail_file("cowrie", self.cowrie_path, normalize_cowrie_event)
        count += self._tail_file("http", self.http_path, normalize_http_event)
        if count > 0:
            self._save_offsets()
        return count

    def _tail_file(self, key: str, path: Path, normalizer) -> int:
        if not path.exists():
            return 0

        file_size = path.stat().st_size
        offset = self.offsets.get(key, 0)
        if file_size < offset:
            # File was rotated or truncated
            offset = 0

        if file_size == offset:
            return 0

        emitted = 0
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("r", encoding="utf-8", errors="replace") as src:
            src.seek(offset)
            lines_to_write: List[str] = []
            while True:
                line = src.readline()
                if not line:
                    break
                if not line.endswith("\n"):
                    # Partial write in progress; stop before advancing offset
                    break
                offset = src.tell()
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    raw = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                canonical = normalizer(raw)
                if canonical is None:
                    continue
                enriched = self.enrich_record(canonical)
                lines_to_write.append(json.dumps(enriched, ensure_ascii=False) + "\n")
                emitted += 1

            if lines_to_write:
                with self._out_lock:
                    with self.out_path.open("a", encoding="utf-8") as out:
                        out.writelines(lines_to_write)
                        out.flush()

        self.offsets[key] = offset
        return emitted


def _background_loop(pipeline: LogPipeline) -> None:
    logger.info("HoneyTrap enricher pipeline started (simulation_mode=%s)", pipeline.simulation_mode)
    while not _STOP_EVENT.is_set():
        try:
            processed = pipeline.process_available()
            if processed:
                logger.info("Enriched and emitted %d event(s)", processed)
        except Exception as exc:
            logger.exception("Error in enricher loop: %s", exc)
        _STOP_EVENT.wait(1.5)


def _load_session_events(session_id: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    if not COWRIE_LOG_PATH.exists():
        return events
    with COWRIE_LOG_PATH.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if session_id not in line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("session") == session_id:
                events.append(rec)
    return events


@app.get("/health")
def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "enricher"})


@app.get("/api/replay/{session_id}")
def api_replay(session_id: str) -> JSONResponse:
    events = _load_session_events(session_id)
    return JSONResponse({"session_id": session_id, "event_count": len(events), "events": events})


@app.get("/replay/{session_id}", response_class=HTMLResponse)
def html_replay(session_id: str) -> HTMLResponse:
    events = _load_session_events(session_id)
    rows = []
    for ev in events:
        ts = html.escape(str(ev.get("timestamp", "")))
        eid = html.escape(str(ev.get("eventid", "")))
        msg = html.escape(str(ev.get("input") or ev.get("message") or ev.get("username") or eid))
        rows.append(f"<tr><td>{ts}</td><td><code>{eid}</code></td><td><pre>{msg}</pre></td></tr>")
    body_rows = "\n".join(rows) if rows else "<tr><td colspan='3'>No events found for session.</td></tr>"
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>HoneyTrap Session Replay - {html.escape(session_id)}</title>
<style>
body{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0b1120;color:#e2e8f0;padding:24px}}
h1{{color:#38bdf8;font-size:1.25rem}}table{{width:100%;border-collapse:collapse;margin-top:16px}}
th,td{{border:1px solid #1e293b;padding:8px 10px;text-align:left;vertical-align:top}}
th{{background:#1e293b;color:#94a3b8}}pre{{margin:0;white-space:pre-wrap;color:#4ade80}}
</style></head><body>
<h1>HoneyTrap Session Replay: {html.escape(session_id)}</h1>
<p>Total recorded Cowrie events: {len(events)}</p>
<table><thead><tr><th>Timestamp (UTC)</th><th>Event</th><th>Details / Command</th></tr></thead>
<tbody>{body_rows}</tbody></table></body></html>"""
    return HTMLResponse(page)


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8090)
