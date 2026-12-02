#!/usr/bin/env python3
"""HoneyTrap Threat Intelligence Report Generator.

Queries Elasticsearch `honeytrap-events*` (or a local enriched JSONL file for
offline runs) and produces both Markdown and PDF Threat Intelligence Reports
containing top findings, IOCs (IPs, file hashes, URLs), MITRE ATT&CK coverage,
and defensive recommendations.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import requests


def fetch_events_from_es(es_url: str, index_pattern: str = "honeytrap-events*", max_docs: int = 5000) -> List[Dict[str, Any]]:
    url = f"{es_url.rstrip('/')}/{index_pattern}/_search"
    query = {
        "size": max_docs,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"match_all": {}},
    }
    resp = requests.post(url, json=query, timeout=15)
    if resp.status_code == 404:
        return []
    resp.raise_for_status()
    hits = resp.json().get("hits", {}).get("hits", [])
    return [h.get("_source", {}) for h in hits]


def fetch_events_from_jsonl(jsonl_path: Path, max_docs: int = 5000) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    if not jsonl_path.exists():
        return events
    with jsonl_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                events.append(json.loads(stripped))
            except json.JSONDecodeError:
                continue
            if len(events) >= max_docs:
                break
    return events


def summarize_events(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    honeypots = Counter()
    event_types = Counter()
    countries = Counter()
    asns = Counter()
    usernames = Counter()
    passwords = Counter()
    commands = Counter()
    mitre = Counter()
    patterns = Counter()
    actors = Counter()
    ip_details: Dict[str, Dict[str, Any]] = {}
    file_hashes: Dict[str, Dict[str, str]] = {}
    payload_urls = Counter()

    for ev in events:
        honeypots[ev.get("honeypot", "unknown")] += 1
        event_types[ev.get("event_type", "unknown")] += 1
        if ev.get("country"):
            countries[ev["country"]] += 1
        if ev.get("asn"):
            asns[ev["asn"]] += 1
        if ev.get("username"):
            usernames[str(ev["username"])] += 1
        if ev.get("password"):
            passwords[str(ev["password"])] += 1
        if ev.get("command"):
            commands[str(ev["command"])] += 1
        for m in ev.get("mitre_technique_names") or []:
            mitre[m] += 1
        det = ev.get("detections") or {}
        for p in det.get("patterns") or []:
            patterns[p] += 1
        actor = det.get("session_actor")
        if actor and actor != "unknown":
            actors[actor] += 1

        ip = ev.get("src_ip")
        if ip:
            rep = ev.get("reputation") or {}
            existing = ip_details.get(ip)
            count = (existing["events"] + 1) if existing else 1
            ip_details[ip] = {
                "ip": ip,
                "events": count,
                "country": ev.get("country", "Unknown"),
                "asn": ev.get("asn", "Unknown"),
                "rdns": ev.get("rdns", "unresolvable"),
                "score": int(rep.get("score", 0)),
                "level": rep.get("level", "unknown"),
            }

        if ev.get("file_hash"):
            file_hashes[ev["file_hash"]] = {
                "sha256": ev["file_hash"],
                "url": ev.get("file_url") or "unknown",
                "src_ip": ip or "unknown",
            }
        if ev.get("file_url"):
            payload_urls[ev["file_url"]] += 1

    sorted_ips = sorted(ip_details.values(), key=lambda x: (-x["score"], -x["events"]))
    timestamps = [ev.get("@timestamp") for ev in events if ev.get("@timestamp")]

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "total_events": len(events),
        "unique_ips": len(ip_details),
        "time_start": min(timestamps) if timestamps else "N/A",
        "time_end": max(timestamps) if timestamps else "N/A",
        "honeypots": honeypots.most_common(),
        "event_types": event_types.most_common(),
        "countries": countries.most_common(10),
        "asns": asns.most_common(10),
        "usernames": usernames.most_common(10),
        "passwords": passwords.most_common(10),
        "commands": commands.most_common(10),
        "mitre": mitre.most_common(10),
        "patterns": patterns.most_common(),
        "actors": actors.most_common(),
        "iocs_ips": sorted_ips[:15],
        "iocs_hashes": list(file_hashes.values()),
        "payload_urls": payload_urls.most_common(10),
    }


def render_markdown(summary: Dict[str, Any]) -> str:
    lines: List[str] = [
        "# HoneyTrap Threat Intelligence Report",
        "",
        f"**Generated:** {summary['generated_at']}  ",
        f"**Observation Window:** `{summary['time_start']}` to `{summary['time_end']}`  ",
        f"**Total Normalized Events:** {summary['total_events']}  ",
        f"**Unique Source IPs:** {summary['unique_ips']}",
        "",
        "---",
        "",
        "## 1. Executive Summary & Top Findings",
        "",
        "### Telemetry Distribution by Honeypot",
    ]
    for hp, cnt in summary["honeypots"]:
        lines.append(f"- **{hp}**: {cnt} events")

    lines += ["", "### Observed Event Types"]
    for et, cnt in summary["event_types"]:
        lines.append(f"- `{et}`: {cnt}")

    lines += ["", "### Behavioral Detections & Session Profiling"]
    if summary["patterns"]:
        for pat, cnt in summary["patterns"]:
            lines.append(f"- **{pat}**: {cnt} occurrences")
    else:
        lines.append("- No behavioral patterns recorded.")
    if summary["actors"]:
        lines.append("- **Session Actor Classification**: " + ", ".join(f"{a}={c}" for a, c in summary["actors"]))

    lines += ["", "### MITRE ATT&CK Techniques Mapped"]
    if summary["mitre"]:
        for tech, cnt in summary["mitre"]:
            lines.append(f"- `{tech}` ({cnt} events)")
    else:
        lines.append("- None mapped.")

    lines += [
        "",
        "## 2. Credential & Command Telemetry",
        "",
        "### Top Attempted Usernames",
        "| Username | Attempts |",
        "| --- | ---: |",
    ]
    for u, c in summary["usernames"]:
        lines.append(f"| `{u}` | {c} |")

    lines += [
        "",
        "### Top Attempted Passwords",
        "| Password | Attempts |",
        "| --- | ---: |",
    ]
    for p, c in summary["passwords"]:
        lines.append(f"| `{p}` | {c} |")

    lines += [
        "",
        "### Top Observed Commands / Exploit Payloads",
        "| Command / Payload | Count |",
        "| --- | ---: |",
    ]
    for cmd, c in summary["commands"]:
        safe_cmd = cmd.replace("|", "\\|").replace("\n", " ")[:120]
        lines.append(f"| `{safe_cmd}` | {c} |")

    lines += [
        "",
        "## 3. Indicators of Compromise (IOCs)",
        "",
        "### Source IP Reputation & Attribution",
        "| IP Address | Country | ASN | rDNS | Rep Score | Level | Events |",
        "| --- | --- | --- | --- | ---: | --- | ---: |",
    ]
    for row in summary["iocs_ips"]:
        lines.append(
            f"| `{row['ip']}` | {row['country']} | {row['asn']} | `{row['rdns']}` | "
            f"{row['score']} | {row['level']} | {row['events']} |"
        )

    lines += ["", "### Downloaded Payload Hashes (SHA-256)"]
    if summary["iocs_hashes"]:
        lines += ["| SHA-256 | Source URL | Attacker IP |", "| --- | --- | --- |"]
        for h in summary["iocs_hashes"]:
            lines.append(f"| `{h['sha256']}` | `{h['url']}` | `{h['src_ip']}` |")
    else:
        lines.append("- No downloaded payload hashes captured in this window.")

    lines += ["", "### Referenced Payload URLs"]
    if summary["payload_urls"]:
        for url, cnt in summary["payload_urls"]:
            lines.append(f"- `{url}` ({cnt} references)")
    else:
        lines.append("- None.")

    lines += [
        "",
        "## 4. Defensive Recommendations",
        "",
        "1. **Enforce Key-Based SSH Authentication:** Disable password authentication (`PasswordAuthentication no`) on all production bastions and relocate administrative SSH off port 22.",
        "2. **Block High-Risk IPs & Autonomous Systems:** Feed the IOC IP list (reputation >= 75) into host firewall (`ufw`/`nftables`) or cloud security groups and rate-limit repeated offending ASNs.",
        "3. **Harden Exposed Web Management Surfaces:** Remove or restrict `/phpmyadmin`, `/wp-login.php`, and `/admin` behind VPN/Zero-Trust Access (ZTNA) and block `/.env` / `/.git` access at the reverse proxy.",
        "4. **Restrict Outbound Egress on Application Hosts:** Limit outbound HTTP/HTTPS/TFTP from application servers to prevent `wget`/`curl` stage-2 payload retrieval (`T1105`).",
        "5. **Deploy Credential Stuffing & Bot Rate Limiting:** Implement Fail2ban or WAF velocity rules targeting multi-username login bursts.",
        "",
    ]
    return "\n".join(lines)


def _pdf_escape(text: str) -> str:
    ascii_text = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def write_minimal_pdf(markdown_text: str, out_path: Path) -> None:
    """Write a clean, valid multi-page PDF 1.4 document with zero external PDF dependencies."""
    raw_lines: List[str] = []
    for line in markdown_text.splitlines():
        clean = line.replace("**", "").replace("`", "")
        if len(clean) <= 95:
            raw_lines.append(clean)
        else:
            words = clean.split(" ")
            buf = ""
            for w in words:
                if len(buf) + len(w) + 1 > 95:
                    raw_lines.append(buf)
                    buf = "  " + w
                else:
                    buf = (buf + " " + w).strip() if buf else w
            if buf:
                raw_lines.append(buf)

    lines_per_page = 52
    pages_lines = [raw_lines[i : i + lines_per_page] for i in range(0, max(1, len(raw_lines)), lines_per_page)]

    objects: List[bytes] = []
    # 1: Catalog, 2: Pages, 3: Font (Helvetica), then pairs of (Page, Content)
    num_pages = len(pages_lines)
    page_obj_ids = [4 + idx * 2 for idx in range(num_pages)]

    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(f"<< /Type /Pages /Kids [ {kids_str} ] /Count {num_pages} >>".encode("ascii"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    for idx, page_lines in enumerate(pages_lines):
        page_id = 4 + idx * 2
        content_id = page_id + 1
        stream_cmds = ["BT", "/F1 9 Tf", "40 760 Td", "13 TL"]
        for line_txt in page_lines:
            stream_cmds.append(f"({_pdf_escape(line_txt)}) Tj T*")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1")

        page_dict = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
        ).encode("ascii")
        content_dict = f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"\nendstream"
        objects.append(page_dict)
        objects.append(content_dict)

    pdf_parts = [b"%PDF-1.4\n"]
    offsets = [0]
    for obj_num, obj_body in enumerate(objects, start=1):
        offsets.append(sum(len(p) for p in pdf_parts))
        pdf_parts.append(f"{obj_num} 0 obj\n".encode("ascii") + obj_body + b"\nendobj\n")

    xref_offset = sum(len(p) for p in pdf_parts)
    xref_lines = [f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii")]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n".encode("ascii"))
    trailer = (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode("ascii")

    out_path.write_bytes(b"".join(pdf_parts + xref_lines + [trailer]))


def generate_reports(
    es_url: str = "http://localhost:9200",
    out_dir: Path = Path("reports"),
    fmt: str = "both",
    from_jsonl: Path | None = None,
) -> Dict[str, Path]:
    if from_jsonl is not None:
        events = fetch_events_from_jsonl(from_jsonl)
    else:
        events = fetch_events_from_es(es_url)

    summary = summarize_events(events)
    md_text = render_markdown(summary)

    out_dir.mkdir(parents=True, exist_ok=True)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    written: Dict[str, Path] = {}

    if fmt in ("md", "both"):
        md_path = out_dir / f"threat_intel_report_{ts_tag}.md"
        latest_md = out_dir / "latest_report.md"
        md_path.write_text(md_text, encoding="utf-8")
        latest_md.write_text(md_text, encoding="utf-8")
        written["md"] = md_path
        written["latest_md"] = latest_md

    if fmt in ("pdf", "both"):
        pdf_path = out_dir / f"threat_intel_report_{ts_tag}.pdf"
        latest_pdf = out_dir / "latest_report.pdf"
        write_minimal_pdf(md_text, pdf_path)
        write_minimal_pdf(md_text, latest_pdf)
        written["pdf"] = pdf_path
        written["latest_pdf"] = latest_pdf

    return written


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate HoneyTrap Threat Intelligence Report")
    parser.add_argument("--es-url", default="http://localhost:9200", help="Elasticsearch base URL")
    parser.add_argument("--out-dir", default="reports", help="Output directory for reports")
    parser.add_argument("--format", choices=["md", "pdf", "both"], default="both", help="Output format")
    parser.add_argument("--from-jsonl", default=None, help="Optional local JSONL file instead of Elasticsearch")
    args = parser.parse_args()

    jsonl_path = Path(args.from_jsonl) if args.from_jsonl else None
    written = generate_reports(
        es_url=args.es_url,
        out_dir=Path(args.out_dir),
        fmt=args.format,
        from_jsonl=jsonl_path,
    )
    for kind, path in written.items():
        print(f"Generated {kind}: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
