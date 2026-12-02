"""Threat Intelligence & GeoIP Enrichment for HoneyTrap.

Supports:
1. MaxMind GeoLite2 local .mmdb databases (auto-downloaded when MAXMIND_LICENSE_KEY is set).
2. Free GeoIP fallback API (ip-api.com) with persistent SQLite caching.
3. Reverse DNS lookup with timeout and caching.
4. AbuseIPDB v2 reputation lookup (when ABUSEIPDB_API_KEY is set) or deterministic heuristic fallback.
5. Simulation IP attribution when SIMULATION_MODE=true for private Docker subnet traffic.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import socket
import sqlite3
import tarfile
import threading
import time
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, Optional

import requests

logger = logging.getLogger("honeytrap.enricher.geoip")

try:
    import geoip2.database  # type: ignore
except ImportError:  # pragma: no cover
    geoip2 = None  # type: ignore


# Diverse public IPs used ONLY when SIMULATION_MODE=true for Docker-private Cowrie sessions,
# plus built-in offline metadata fallback if outbound DNS/API is unreachable.
SIMULATED_ATTACKER_POOL = [
    {
        "ip": "185.220.101.42",
        "country": "Germany",
        "country_code": "DE",
        "city": "Frankfurt am Main",
        "lat": 50.1109,
        "lon": 8.6821,
        "asn": "AS205100 F3 Netze e.V.",
        "asn_number": 205100,
        "rdns": "tor-exit-42.f3netze.de",
        "rep_score": 92,
    },
    {
        "ip": "45.155.205.91",
        "country": "Netherlands",
        "country_code": "NL",
        "city": "Amsterdam",
        "lat": 52.3676,
        "lon": 4.9041,
        "asn": "AS49870 Alsycon B.V.",
        "asn_number": 49870,
        "rdns": "scanner-91.alsycon.nl",
        "rep_score": 88,
    },
    {
        "ip": "198.51.100.77",
        "country": "United States",
        "country_code": "US",
        "city": "Ashburn",
        "lat": 39.0438,
        "lon": -77.4874,
        "asn": "AS14061 DigitalOcean, LLC",
        "asn_number": 14061,
        "rdns": "vps-198-51-100-77.example.net",
        "rep_score": 76,
    },
    {
        "ip": "103.145.13.84",
        "country": "Singapore",
        "country_code": "SG",
        "city": "Singapore",
        "lat": 1.3521,
        "lon": 103.8198,
        "asn": "AS138915 Kaopu Cloud HK Limited",
        "asn_number": 138915,
        "rdns": "host-103-145-13-84.kaopucloud.com",
        "rep_score": 84,
    },
    {
        "ip": "177.54.148.19",
        "country": "Brazil",
        "country_code": "BR",
        "city": "Sao Paulo",
        "lat": -23.5505,
        "lon": -46.6333,
        "asn": "AS262589 Rede Telefonia Brasil",
        "asn_number": 262589,
        "rdns": "19.148.54.177.dsl.brasil.net.br",
        "rep_score": 68,
    },
    {
        "ip": "51.158.112.63",
        "country": "France",
        "country_code": "FR",
        "city": "Paris",
        "lat": 48.8566,
        "lon": 2.3522,
        "asn": "AS12876 Scaleway S.A.S.",
        "asn_number": 12876,
        "rdns": "51-158-112-63.rev.poneytelecom.eu",
        "rep_score": 79,
    },
    {
        "ip": "139.162.184.22",
        "country": "Japan",
        "country_code": "JP",
        "city": "Tokyo",
        "lat": 35.6762,
        "lon": 139.6503,
        "asn": "AS63949 Akamai Connected Cloud",
        "asn_number": 63949,
        "rdns": "li1484-22.members.linode.com",
        "rep_score": 64,
    },
    {
        "ip": "203.0.113.55",
        "country": "United Kingdom",
        "country_code": "GB",
        "city": "London",
        "lat": 51.5072,
        "lon": -0.1276,
        "asn": "AS16509 Amazon.com, Inc.",
        "asn_number": 16509,
        "rdns": "ec2-203-0-113-55.eu-west-2.compute.amazonaws.com",
        "rep_score": 72,
    },
]

OFFLINE_POOL_BY_IP = {entry["ip"]: entry for entry in SIMULATED_ATTACKER_POOL}


def is_private_or_reserved(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
    except ValueError:
        return True


def resolve_simulated_ip(raw_ip: str, session_id: Optional[str]) -> str:
    """Map private Docker IP from simulator to a consistent public IP in SIMULATION_MODE."""
    key = session_id or raw_ip
    digest = hashlib.sha256(key.encode("utf-8")).digest()
    idx = int.from_bytes(digest[:2], "big") % len(SIMULATED_ATTACKER_POOL)
    return SIMULATED_ATTACKER_POOL[idx]["ip"]


class EnrichmentClient:
    """Thread-safe threat intel enricher with MaxMind, free API fallback, rDNS, and AbuseIPDB."""

    def __init__(
        self,
        cache_db_path: Optional[Path] = None,
        maxmind_dir: Optional[Path] = None,
        cache_ttl: int = 86400,
        maxmind_license_key: str = "",
        maxmind_account_id: str = "",
        abuseipdb_api_key: str = "",
        allow_external_network: bool = True,
    ) -> None:
        self.cache_db_path = cache_db_path or Path(os.getenv("ENRICHMENT_CACHE_DB", "/cache/enrichment_cache.sqlite"))
        self.maxmind_dir = maxmind_dir or Path(os.getenv("MAXMIND_DB_DIR", "/cache/maxmind"))
        self.cache_ttl = int(os.getenv("ENRICHMENT_CACHE_TTL", str(cache_ttl)))
        self.maxmind_license_key = maxmind_license_key or os.getenv("MAXMIND_LICENSE_KEY", "").strip()
        self.maxmind_account_id = maxmind_account_id or os.getenv("MAXMIND_ACCOUNT_ID", "").strip()
        self.abuseipdb_api_key = abuseipdb_api_key or os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self.allow_external_network = allow_external_network

        self._lock = threading.Lock()
        self._city_reader = None
        self._asn_reader = None
        self._init_cache_db()
        self._init_maxmind()

    def _init_cache_db(self) -> None:
        self.cache_db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.cache_db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ip_enrichment (
                    ip TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            conn.commit()

    def _init_maxmind(self) -> None:
        if geoip2 is None:
            return
        self.maxmind_dir.mkdir(parents=True, exist_ok=True)
        city_mmdb = self.maxmind_dir / "GeoLite2-City.mmdb"
        asn_mmdb = self.maxmind_dir / "GeoLite2-ASN.mmdb"

        if self.maxmind_license_key and self.allow_external_network:
            if not city_mmdb.exists():
                self._download_maxmind_edition("GeoLite2-City", city_mmdb)
            if not asn_mmdb.exists():
                self._download_maxmind_edition("GeoLite2-ASN", asn_mmdb)

        if city_mmdb.exists():
            try:
                self._city_reader = geoip2.database.Reader(str(city_mmdb))
                logger.info("Loaded MaxMind GeoLite2-City from %s", city_mmdb)
            except Exception as exc:
                logger.warning("Failed to open GeoLite2-City.mmdb: %s", exc)
        if asn_mmdb.exists():
            try:
                self._asn_reader = geoip2.database.Reader(str(asn_mmdb))
                logger.info("Loaded MaxMind GeoLite2-ASN from %s", asn_mmdb)
            except Exception as exc:
                logger.warning("Failed to open GeoLite2-ASN.mmdb: %s", exc)

    def _download_maxmind_edition(self, edition_id: str, target_path: Path) -> None:
        url = (
            f"https://download.maxmind.com/app/geoip_download"
            f"?edition_id={edition_id}&license_key={self.maxmind_license_key}&suffix=tar.gz"
        )
        try:
            resp = requests.get(url, timeout=15)
            resp.raise_for_status()
            with tarfile.open(fileobj=BytesIO(resp.content), mode="r:gz") as tf:
                for member in tf.getmembers():
                    if member.name.endswith(".mmdb"):
                        extracted = tf.extractfile(member)
                        if extracted is not None:
                            target_path.write_bytes(extracted.read())
                            logger.info("Downloaded MaxMind %s to %s", edition_id, target_path)
                            return
        except Exception as exc:
            logger.warning("Could not download MaxMind %s (falling back to API): %s", edition_id, exc)

    def _get_cached(self, ip: str) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            with sqlite3.connect(self.cache_db_path) as conn:
                row = conn.execute(
                    "SELECT payload, updated_at FROM ip_enrichment WHERE ip = ?", (ip,)
                ).fetchone()
        if not row:
            return None
        payload_str, updated_at = row
        if now - updated_at > self.cache_ttl:
            return None
        try:
            return json.loads(payload_str)
        except json.JSONDecodeError:
            return None

    def _set_cached(self, ip: str, data: Dict[str, Any]) -> None:
        now = int(time.time())
        with self._lock:
            with sqlite3.connect(self.cache_db_path) as conn:
                conn.execute(
                    """
                    INSERT INTO ip_enrichment (ip, payload, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(ip) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at
                    """,
                    (ip, json.dumps(data), now),
                )
                conn.commit()

    def _lookup_maxmind(self, ip: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        if self._city_reader is not None:
            try:
                city_resp = self._city_reader.city(ip)
                result["country"] = city_resp.country.name or "Unknown"
                result["country_code"] = city_resp.country.iso_code or "XX"
                result["city"] = city_resp.city.name or "Unknown"
                if city_resp.location.latitude is not None and city_resp.location.longitude is not None:
                    result["lat"] = float(city_resp.location.latitude)
                    result["lon"] = float(city_resp.location.longitude)
                result["geo_source"] = "maxmind_geolite2"
            except Exception:
                pass
        if self._asn_reader is not None:
            try:
                asn_resp = self._asn_reader.asn(ip)
                num = asn_resp.autonomous_system_number
                org = asn_resp.autonomous_system_organization or "Unknown"
                if num:
                    result["asn_number"] = int(num)
                    result["asn"] = f"AS{num} {org}"
            except Exception:
                pass
        return result

    def _lookup_free_geo_api(self, ip: str) -> Dict[str, Any]:
        if not self.allow_external_network:
            return {}
        try:
            url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,as,asname,reverse"
            resp = requests.get(url, timeout=3)
            if resp.status_code == 200:
                body = resp.json()
                if body.get("status") == "success":
                    as_raw = body.get("as", "")
                    asn_num = 0
                    if as_raw.startswith("AS"):
                        try:
                            asn_num = int(as_raw.split()[0][2:])
                        except ValueError:
                            asn_num = 0
                    return {
                        "country": body.get("country") or "Unknown",
                        "country_code": body.get("countryCode") or "XX",
                        "city": body.get("city") or "Unknown",
                        "lat": body.get("lat"),
                        "lon": body.get("lon"),
                        "asn": as_raw or "Unknown",
                        "asn_number": asn_num,
                        "rdns_hint": body.get("reverse") or "",
                        "geo_source": "ip-api",
                    }
        except Exception as exc:
            logger.debug("Free GeoIP lookup failed for %s: %s", ip, exc)
        return {}

    def _lookup_rdns(self, ip: str, hint: str = "") -> str:
        if hint:
            return hint
        if not self.allow_external_network:
            return "unresolvable"
        old_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(1.5)
            host, _, _ = socket.gethostbyaddr(ip)
            return host
        except Exception:
            return "unresolvable"
        finally:
            socket.setdefaulttimeout(old_timeout)

    def _lookup_reputation(self, ip: str, fallback_score: Optional[int] = None) -> Dict[str, Any]:
        if self.abuseipdb_api_key and self.allow_external_network and not is_private_or_reserved(ip):
            try:
                resp = requests.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": self.abuseipdb_api_key, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    timeout=4,
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    score = int(data.get("abuseConfidenceScore", 0))
                    return {
                        "score": score,
                        "level": self._score_to_level(score),
                        "source": "abuseipdb",
                        "reports_count": int(data.get("totalReports", 0)),
                        "is_tor": bool(data.get("isTor", False)),
                    }
            except Exception as exc:
                logger.debug("AbuseIPDB lookup failed for %s: %s", ip, exc)

        score = fallback_score if fallback_score is not None else (10 if is_private_or_reserved(ip) else 50)
        return {
            "score": score,
            "level": self._score_to_level(score),
            "source": "local_heuristic",
            "reports_count": 0,
            "is_tor": ip.startswith("185.220."),
        }

    @staticmethod
    def _score_to_level(score: int) -> str:
        if score >= 75:
            return "malicious"
        if score >= 40:
            return "suspicious"
        if score > 0:
            return "low_risk"
        return "unknown"

    def enrich_ip(self, ip: str) -> Dict[str, Any]:
        """Return cached or freshly looked up GeoIP, ASN, rDNS, and reputation data for an IP."""
        cached = self._get_cached(ip)
        if cached is not None:
            return cached

        if is_private_or_reserved(ip) and ip not in OFFLINE_POOL_BY_IP:
            data = {
                "country": "Private Network",
                "country_code": "ZZ",
                "city": "Local",
                "asn": "AS0 Private / RFC1918",
                "asn_number": 0,
                "rdns": "localhost",
                "geoip": {"country_name": "Private Network", "country_iso_code": "ZZ", "city_name": "Local"},
                "reputation": self._lookup_reputation(ip, fallback_score=10),
                "geo_source": "rfc1918",
            }
            self._set_cached(ip, data)
            return data

        geo = self._lookup_maxmind(ip)
        if not geo or "country" not in geo or "asn" not in geo:
            api_geo = self._lookup_free_geo_api(ip)
            for k, v in api_geo.items():
                geo.setdefault(k, v)

        # Deterministic offline fallback for curated simulation IPs (or TEST-NET documentation IPs)
        pool_entry = OFFLINE_POOL_BY_IP.get(ip)
        if pool_entry:
            geo.setdefault("country", pool_entry["country"])
            geo.setdefault("country_code", pool_entry["country_code"])
            geo.setdefault("city", pool_entry["city"])
            geo.setdefault("lat", pool_entry["lat"])
            geo.setdefault("lon", pool_entry["lon"])
            geo.setdefault("asn", pool_entry["asn"])
            geo.setdefault("asn_number", pool_entry["asn_number"])
            geo.setdefault("rdns_hint", pool_entry["rdns"])
            geo.setdefault("geo_source", "offline_fallback")

        country = geo.get("country") or "Unknown"
        country_code = geo.get("country_code") or "XX"
        city = geo.get("city") or "Unknown"
        asn = geo.get("asn") or "Unknown"
        asn_number = int(geo.get("asn_number") or 0)
        rdns = self._lookup_rdns(ip, hint=geo.get("rdns_hint", ""))
        rep = self._lookup_reputation(ip, fallback_score=pool_entry["rep_score"] if pool_entry else None)

        geoip_obj: Dict[str, Any] = {
            "country_name": country,
            "country_iso_code": country_code,
            "city_name": city,
        }
        if geo.get("lat") is not None and geo.get("lon") is not None:
            geoip_obj["location"] = {"lat": float(geo["lat"]), "lon": float(geo["lon"])}

        data = {
            "country": country,
            "country_code": country_code,
            "city": city,
            "asn": asn,
            "asn_number": asn_number,
            "rdns": rdns,
            "geoip": geoip_obj,
            "reputation": rep,
            "geo_source": geo.get("geo_source", "unknown"),
        }
        self._set_cached(ip, data)
        return data
