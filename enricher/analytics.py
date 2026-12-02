"""HoneyTrap Event Normalizer, Pattern Detector, and MITRE ATT&CK Mapper."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

COMMON_USERNAMES = {
    "root", "admin", "administrator", "ubuntu", "user", "test", "guest",
    "postgres", "mysql", "oracle", "deploy", "pi", "support", "www-data",
    "ftp", "apache", "nginx", "jenkins", "git", "ansible",
}

COMMON_PASSWORDS = {
    "123456", "12345678", "12345", "1234", "password", "password123",
    "admin", "admin123", "root", "toor", "qwerty", "abc123", "letmein",
    "welcome", "ubuntu", "postgres", "test", "guest", "pass", "pass123",
    "changeme", "default", "deploy2024", "p@ssw0rd", "1q2w3e4r",
}

DOWNLOADER_REGEX = re.compile(
    r"\b(wget|curl|tftp|ftpget|scp|fetch|busybox\s+wget)\b|urllib\.request|Invoke-WebRequest",
    re.IGNORECASE,
)

MITRE_RULES: List[Tuple[re.Pattern[str], Dict[str, str]]] = [
    (
        re.compile(r"\b(wget|curl|tftp|ftpget|scp|fetch|busybox\s+wget)\b", re.IGNORECASE),
        {"technique_id": "T1105", "technique_name": "Ingress Tool Transfer", "tactic": "Command and Control"},
    ),
    (
        re.compile(r"\b(uname|lscpu|nproc|uptime|free|df|hostnamectl|/proc/cpuinfo|/etc/os-release|/etc/issue)\b", re.IGNORECASE),
        {"technique_id": "T1082", "technique_name": "System Information Discovery", "tactic": "Discovery"},
    ),
    (
        re.compile(r"\b(whoami|id|w|who|last|/etc/passwd|/etc/shadow|/etc/group)\b", re.IGNORECASE),
        {"technique_id": "T1087.001", "technique_name": "Account Discovery: Local Account", "tactic": "Discovery"},
    ),
    (
        re.compile(r"\b(ps|top|htop|pgrep|pidof)\b", re.IGNORECASE),
        {"technique_id": "T1057", "technique_name": "Process Discovery", "tactic": "Discovery"},
    ),
    (
        re.compile(r"\b(ifconfig|ip\s+addr|ip\s+a|netstat|ss|route|arp|/etc/hosts)\b", re.IGNORECASE),
        {"technique_id": "T1016", "technique_name": "System Network Configuration Discovery", "tactic": "Discovery"},
    ),
    (
        re.compile(r"\b(ls|find|locate|pwd|\.bash_history)\b", re.IGNORECASE),
        {"technique_id": "T1083", "technique_name": "File and Directory Discovery", "tactic": "Discovery"},
    ),
    (
        re.compile(r"\b(bash|sh|zsh|python3?|perl|chmod\s+\+?x|nohup)\b", re.IGNORECASE),
        {"technique_id": "T1059.004", "technique_name": "Command and Scripting Interpreter: Unix Shell", "tactic": "Execution"},
    ),
    (
        re.compile(r"\b(crontab|/etc/cron|systemctl\s+enable)\b", re.IGNORECASE),
        {"technique_id": "T1053.003", "technique_name": "Scheduled Task/Job: Cron", "tactic": "Persistence"},
    ),
    (
        re.compile(r"(authorized_keys|\.ssh/)", re.IGNORECASE),
        {"technique_id": "T1098.004", "technique_name": "Account Manipulation: SSH Authorized Keys", "tactic": "Persistence"},
    ),
    (
        re.compile(r"\b(xmrig|minerd|cpuminer|stratum\+tcp|cryptonight)\b", re.IGNORECASE),
        {"technique_id": "T1496", "technique_name": "Resource Hijacking", "tactic": "Impact"},
    ),
    (
        re.compile(r"\b(rm\s+-rf|history\s+-c|unset\s+HISTFILE)\b", re.IGNORECASE),
        {"technique_id": "T1070.004", "technique_name": "Indicator Removal: File Deletion", "tactic": "Defense Evasion"},
    ),
]


def parse_iso_timestamp(ts: Optional[str]) -> datetime:
    if not ts:
        return datetime.now(timezone.utc)
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def map_mitre_attack(event_type: str, command: Optional[str]) -> List[Dict[str, str]]:
    """Map normalized event_type and observed command text to MITRE ATT&CK techniques."""
    techniques: Dict[str, Dict[str, str]] = {}

    if event_type in ("login_failed", "login_attempt", "http_brute_force"):
        techniques["T1110.001"] = {
            "technique_id": "T1110.001",
            "technique_name": "Brute Force: Password Guessing",
            "tactic": "Credential Access",
        }
    elif event_type == "login_success":
        techniques["T1078"] = {
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "tactic": "Initial Access",
        }
    elif event_type == "file_download":
        techniques["T1105"] = {
            "technique_id": "T1105",
            "technique_name": "Ingress Tool Transfer",
            "tactic": "Command and Control",
        }
    elif event_type == "http_exploit_attempt":
        techniques["T1190"] = {
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "tactic": "Initial Access",
        }
    elif event_type == "http_scanner":
        techniques["T1595.002"] = {
            "technique_id": "T1595.002",
            "technique_name": "Active Scanning: Vulnerability Scanning",
            "tactic": "Reconnaissance",
        }

    if command:
        for pattern, tech in MITRE_RULES:
            if pattern.search(command):
                techniques[tech["technique_id"]] = tech

    return list(techniques.values())


class PatternDetector:
    """Stateful detector for credential stuffing, wordlists, bot vs human timing, and downloaders."""

    def __init__(self, stuffing_window_sec: int = 600) -> None:
        self.stuffing_window_sec = stuffing_window_sec
        self._ip_creds: Dict[str, Deque[Tuple[float, str]]] = defaultdict(deque)
        self._ip_downloader_count: Dict[str, int] = defaultdict(int)
        self._session_cmd_times: Dict[str, List[float]] = defaultdict(list)

    def evaluate(
        self,
        src_ip: str,
        session_id: Optional[str],
        ts: datetime,
        username: Optional[str],
        password: Optional[str],
        command: Optional[str],
    ) -> Dict[str, Any]:
        epoch = ts.timestamp()
        patterns: List[str] = []

        is_wordlist = False
        if username and username.lower() in COMMON_USERNAMES:
            is_wordlist = True
        if password and password.lower() in COMMON_PASSWORDS:
            is_wordlist = True
        if is_wordlist:
            patterns.append("common_wordlist")

        is_stuffing = False
        if username is not None or password is not None:
            cred_pair = f"{username or ''}:{password or ''}"
            q = self._ip_creds[src_ip]
            q.append((epoch, cred_pair))
            while q and (epoch - q[0][0]) > self.stuffing_window_sec:
                q.popleft()
            distinct_creds = {pair for _, pair in q}
            if len(distinct_creds) >= 3:
                is_stuffing = True
                patterns.append("credential_stuffing")

        is_downloader = False
        if command and DOWNLOADER_REGEX.search(command):
            is_downloader = True
            self._ip_downloader_count[src_ip] += 1
            patterns.append("downloader_command")
            if self._ip_downloader_count[src_ip] >= 2:
                patterns.append("repeated_downloader")

        session_actor = "unknown"
        avg_interval: Optional[float] = None
        if command and session_id:
            times = self._session_cmd_times[session_id]
            times.append(epoch)
            # Detect chained one-liners typical of automated SSH bots
            if len(times) == 1 and ("&&" in command or ";" in command) and len(command) > 35:
                session_actor = "bot"
                patterns.append("bot_session")
            elif len(times) >= 2:
                deltas = [max(0.0, times[i] - times[i - 1]) for i in range(1, len(times))]
                avg_interval = round(sum(deltas) / len(deltas), 3)
                if avg_interval < 1.2:
                    session_actor = "bot"
                    patterns.append("bot_session")
                else:
                    session_actor = "human"
                    patterns.append("human_session")

        return {
            "patterns": sorted(set(patterns)),
            "session_actor": session_actor,
            "avg_command_interval_sec": avg_interval,
            "is_credential_stuffing": is_stuffing,
            "is_common_wordlist": is_wordlist,
            "is_downloader": is_downloader,
        }


def normalize_cowrie_event(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Map a raw Cowrie JSON log record to a pre-enrichment canonical dictionary."""
    eventid = raw.get("eventid", "")
    ts_str = raw.get("timestamp")
    dt = parse_iso_timestamp(ts_str)
    src_ip = raw.get("src_ip")
    if not src_ip:
        return None

    protocol = "telnet" if "telnet" in str(raw.get("protocol", "")).lower() or raw.get("dst_port") == 2223 else "ssh"
    honeypot = f"cowrie-{protocol}"
    session_id = raw.get("session")

    event_type_map = {
        "cowrie.session.connect": "session_connect",
        "cowrie.session.closed": "session_closed",
        "cowrie.login.failed": "login_failed",
        "cowrie.login.success": "login_success",
        "cowrie.command.input": "command_executed",
        "cowrie.session.file_download": "file_download",
        "cowrie.client.version": "client_fingerprint",
    }
    if eventid not in event_type_map:
        return None

    event_type = event_type_map[eventid]
    command = raw.get("input") if eventid == "cowrie.command.input" else None
    file_hash = raw.get("shasum") if eventid == "cowrie.session.file_download" else None
    file_url = raw.get("url") if eventid == "cowrie.session.file_download" else None

    return {
        "timestamp": dt.isoformat().replace("+00:00", "Z"),
        "@timestamp": dt.isoformat().replace("+00:00", "Z"),
        "honeypot": honeypot,
        "protocol": protocol,
        "raw_src_ip": src_ip,
        "src_port": int(raw.get("src_port") or 0),
        "dst_port": int(raw.get("dst_port") or (2223 if protocol == "telnet" else 2222)),
        "session_id": session_id,
        "event_type": event_type,
        "username": raw.get("username"),
        "password": raw.get("password"),
        "command": command,
        "file_hash": file_hash,
        "file_url": file_url,
        "tty_log_path": raw.get("ttylog"),
        "session_replay_url": f"http://localhost:8090/replay/{session_id}" if session_id else None,
        "http_method": None,
        "http_path": None,
        "http_user_agent": None,
        "http_body": None,
        "http_classification": None,
        "raw_eventid": eventid,
    }


def normalize_http_event(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Map a raw HTTP honeypot JSONL record to a pre-enrichment canonical dictionary."""
    src_ip = raw.get("src_ip")
    if not src_ip:
        return None
    dt = parse_iso_timestamp(raw.get("timestamp"))
    classification = raw.get("classification", "scanner")
    event_type = raw.get("event_type") or f"http_{classification}"

    # Treat HTTP path+body exploits as command/payload context for MITRE mapping if relevant
    payload_for_mitre = " ".join(
        p for p in [raw.get("path") or "", raw.get("query") or "", raw.get("body") or ""] if p
    )

    return {
        "timestamp": dt.isoformat().replace("+00:00", "Z"),
        "@timestamp": dt.isoformat().replace("+00:00", "Z"),
        "honeypot": "http-honeypot",
        "protocol": "http",
        "raw_src_ip": src_ip,
        "src_port": int(raw.get("src_port") or 0),
        "dst_port": int(raw.get("dst_port") or 8080),
        "session_id": None,
        "event_type": event_type,
        "username": raw.get("username"),
        "password": raw.get("password"),
        "command": payload_for_mitre if classification == "exploit_attempt" else None,
        "file_hash": None,
        "file_url": None,
        "tty_log_path": None,
        "session_replay_url": None,
        "http_method": raw.get("method"),
        "http_path": raw.get("path"),
        "http_user_agent": raw.get("user_agent"),
        "http_body": raw.get("body"),
        "http_classification": classification,
        "raw_eventid": event_type,
    }


def build_event_id(canonical: Dict[str, Any]) -> str:
    seed = (
        f"{canonical.get('@timestamp')}|{canonical.get('honeypot')}|"
        f"{canonical.get('raw_src_ip')}|{canonical.get('session_id')}|"
        f"{canonical.get('event_type')}|{canonical.get('username')}|"
        f"{canonical.get('command')}|{canonical.get('http_path')}"
    )
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]
