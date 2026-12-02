# HoneyTrap — Containerized Honeypot & Threat Intelligence Platform

HoneyTrap is a security-hardened, multi-sensor honeypot and threat-analytics platform orchestrated with Docker Compose. It combines **Cowrie** (SSH/Telnet deception), a custom **FastAPI HTTP Honeypot** (`/admin`, `/phpmyadmin`, `/wp-login.php`, exploit/scanner lures), a Python **Threat Enrichment & Behavioral Analytics Engine** (GeoIP, rDNS, AbuseIPDB, pattern detection, MITRE ATT&CK mapping), and **Filebeat -> Elasticsearch -> Kibana** with auto-provisioned SOC dashboards and automated Markdown/PDF Threat Intelligence reporting.

By default, HoneyTrap runs in **local-only simulation mode** (`SIMULATION_MODE=true`, bound to `127.0.0.1`) using an attacker simulator container so you can inspect telemetry immediately without exposing your host to the public internet.

---

## Architecture

```mermaid
flowchart LR
    subgraph HoneypotNet["Isolated Honeypot Network (honeypot_net)"]
        SIM["attacker-simulator<br/>(SIMULATION_MODE=true)"] -->|SSH :2222| COW["Cowrie SSH/Telnet<br/>Fake FS + TTY + noexec downloads"]
        SIM -->|HTTP :8080| HTTP["Custom HTTP Honeypot<br/>/admin, /phpmyadmin, /wp-login.php"]
    end

    COW -.->|"cowrie_logs (ro)"| ENR
    HTTP -.->|"http_logs (ro)"| ENR

    subgraph AnalyticsNet["Isolated Analytics Network (analytics_net)"]
        ENR["Python Enricher & Replay UI :8090<br/>GeoIP + rDNS + AbuseIPDB + MITRE ATT&CK"] -->|"enriched_logs"| FB["Filebeat 8.15.5"]
        FB -->|"Bulk Index"| ES["Elasticsearch 8.15.5<br/>honeytrap-events-*"]
        ES --> KIB["Kibana 8.15.5 :5601<br/>Pre-provisioned SOC Dashboard"]
        INIT["elastic-init<br/>Template + Saved Objects"] --> ES
        INIT --> KIB
    end

    ES --> REP["report.py<br/>Threat Intel Report (MD + PDF)"]
```

### Stack Justification: Filebeat -> Elasticsearch -> Kibana
HoneyTrap uses **Filebeat + Elasticsearch + Kibana** rather than Grafana + Loki because:
1. **Rich Typed Security Schema & GeoIP Maps:** Elasticsearch natively indexes `ip`, `geo_point`, `nested` MITRE ATT&CK arrays, and exact `keyword` facets (`username`, `password`, `asn`, `file_hash`), powering Kibana's built-in Maps and multi-field aggregations without regex extraction at query time.
2. **Zero-Touch Auto-Provisioned Dashboards:** Kibana's Saved Objects API (`POST /api/saved_objects/_import`) lets `elastic-init` automatically configure the Data View (including clickable session replay URLs), visualizations, map, and SOC dashboard on first boot.
3. **Programmatic Threat Reporting:** `report.py` queries Elasticsearch's REST `_search` API directly to extract IOCs, credential frequencies, and MITRE techniques into Markdown and PDF reports.

---

## Quick Start (Local Simulation Mode)

### Prerequisites
- Docker Engine & Docker Compose v2 (`docker compose`)
- At least **4 GB RAM** allocated to Docker (Elasticsearch + Kibana + Cowrie)
- Python 3.9+ (for running `report.py` on the host)

### 1. Configure Environment
```bash
cp .env.example .env
# Optional: add MAXMIND_LICENSE_KEY and/or ABUSEIPDB_API_KEY in .env
```

### 2. Launch the Entire Stack
```bash
docker compose up -d
```

Wait ~60–90 seconds for Elasticsearch, Kibana, and `elastic-init` to become healthy.

### 3. Access Dashboards & Services (Local-Only by Default)
| Service | URL | Notes |
| --- | --- | --- |
| **Kibana SOC Dashboard** | `http://127.0.0.1:5601/app/dashboards#/view/honeytrap-soc-dashboard` | Auto-imported on boot |
| **Session Replay Viewer** | `http://127.0.0.1:8090/replay/<session_id>` | Linked directly from Kibana |
| **HTTP Honeypot** | `http://127.0.0.1:8080/admin` (` /phpmyadmin`, `/wp-login.php`) | Classified & logged |
| **Cowrie SSH / Telnet** | `127.0.0.1:2222` (SSH), `127.0.0.1:2223` (Telnet) | Hostname `prod-web-eu-01` |
| **Elasticsearch API** | `http://127.0.0.1:9200` | Index pattern `honeytrap-events*` |

### 4. Verify End-to-End & Generate a Report
```bash
chmod +x verify.sh
./verify.sh
```
Or generate a Threat Intelligence Report manually anytime:
```bash
python3 report.py --es-url http://127.0.0.1:9200 --out-dir ./reports --format both
```

---

## Security Hardening Controls

- **Non-Root Execution:** Every container (`cowrie`, `http-honeypot`, `enricher`, `filebeat`, `elasticsearch`, `kibana`, `elastic-init`, `attacker-simulator`) runs as non-root (`UID 1000`).
- **Read-Only Root Filesystems:** `cowrie`, `http-honeypot`, `enricher`, `filebeat`, `elastic-init`, and `attacker-simulator` run with `read_only: true`, `no-new-privileges:true`, `privileged: false`, and `cap_drop: [ALL]`.
- **Non-Executable Download Quarantine:** Cowrie's download directory (`/cowrie/cowrie-git/var/lib/cowrie/downloads`) is backed by an isolated `tmpfs` mounted with `noexec,nosuid,nodev`.
- **Network Segmentation:** Honeypot containers live exclusively on `honeypot_net` and have **no network route** to Elasticsearch, Kibana, Filebeat, or the Enricher. Telemetry crosses the boundary only via read-only log volume mounts (`:ro`).
- **Resource Limits:** CPU and memory limits are enforced on every service to prevent denial-of-service / OOM exhaustion against the host.

---

## Deploying on a Cloud VM (Optional Public Exposure)

> **Warning:** Only expose honeypots on a dedicated, disposable cloud VM with zero sensitive data or internal VPC peering. Keep `SIMULATION_MODE=true` for local testing.

1. **Provision a Free-Tier / Low-Cost Cloud VM:**
   - Choose Ubuntu 24.04 LTS with at least **2 GB RAM** (e.g., Oracle Cloud Always Free Ampere, or a 1 GB AWS EC2 `t2.micro` / GCP `e2-micro` with a 2 GB swap file enabled for Elasticsearch).
2. **Move Real Administrative SSH Off Port 22:**
   - Edit `/etc/ssh/sshd_config` on the VM and set:
     ```text
     Port 22222
     PasswordAuthentication no
     PermitRootLogin no
     ```
   - Open `22222/tcp` in your firewall **first**, restart `sshd`, and verify you can SSH in on port `22222` in a **second terminal** before closing your current session.
3. **Configure Host Firewall (`ufw`) & Cloud Security Group:**
   - **Allow from `0.0.0.0/0` (honeypot lures only):** `22/tcp` (or redirect `22 -> 2222`), `23/tcp` (redirect `23 -> 2223`), `80/tcp` (redirect `80 -> 8080`).
   - **Allow from YOUR trusted admin IP ONLY:** `22222/tcp` (real SSH).
   - **Keep `9200` (Elasticsearch), `5601` (Kibana), and `8090` (Replay UI) bound to `127.0.0.1`!** Access Kibana safely over an SSH tunnel:
     ```bash
     ssh -p 22222 -N -L 5601:127.0.0.1:5601 -L 8090:127.0.0.1:8090 ubuntu@<VM_PUBLIC_IP>
     ```
4. **Switch `.env` to Live Mode:**
   - Set `SIMULATION_MODE=false` in `.env` (disables `X-Forwarded-For` trust and disables simulated traffic).
   - Expose honeypot ports in an override `docker-compose.prod.yml` binding `0.0.0.0:22:2222`, `0.0.0.0:23:2223`, `0.0.0.0:80:8080` while keeping Elasticsearch/Kibana on `127.0.0.1`.
   - Start with `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d`.

---

## Legal & Ethical Warning

- **Authorized Infrastructure Only:** Deploy HoneyTrap solely on systems and networks you own or have explicit written authorization to monitor.
- **Passive Observation Only:** Never configure automated hack-back, counter-exploitation, or outbound scanning against captured source IPs.
- **Cloud Provider Compliance:** Verify your cloud provider's Acceptable Use Policy regarding honeypots and credential/malware capture before exposing public ports.
- **Credential & Malware Hygiene:** Treat captured payloads in `cowrie_downloads` as potentially hostile malware and handle captured credentials/IPs in accordance with applicable data-retention and privacy laws.

---

## Real-World Deployment Findings Template

*(Complete this section after exposing HoneyTrap on an isolated cloud VM for 48–72 hours.)*

- **Deployment Window:** `YYYY-MM-DD` to `YYYY-MM-DD` (Cloud Provider / Region: `________`)
- **Total Events Captured:** `________` across `________` unique source IPs
- **Most Targeted Services:** `SSH (port 22) / Telnet (port 23) / HTTP (/wp-login.php, /.env)`
- **Top 5 Source Countries & ASNs:**
  1. `________`
  2. `________`
  3. `________`
- **Top Observed Credentials:** `________`
- **Dominant Attack Patterns & MITRE ATT&CK Techniques:** `________`
- **Notable Malware Samples (SHA-256) & Dropper URLs:** `________`
- **Key Lessons Learned:** `________`

---

## Project Summary (Resume-Ready)

- Architected **HoneyTrap**, a containerized multi-sensor honeypot platform (Cowrie SSH/Telnet + custom FastAPI HTTP deception portal) isolated via segmented Docker bridge networks, non-root execution, read-only filesystems, and `noexec` payload quarantine volumes.
- Engineered an automated Python threat-enrichment pipeline normalizing heterogeneous JSON logs into a unified schema enriched with MaxMind GeoLite2 / fallback GeoIP, reverse DNS, AbuseIPDB reputation scoring, and stateful SQLite caching.
- Implemented behavioral analytics detecting credential stuffing, common wordlist attacks, bot-vs-human session timing, and `wget`/`curl` dropper chains mapped to **MITRE ATT&CK** techniques (`T1110.001`, `T1105`, `T1059.004`, `T1082`, `T1496`).
- Built an end-to-end **Filebeat -> Elasticsearch -> Kibana** SOC observability stack with auto-provisioned dashboards, live session-replay links, an automated attacker simulator, and a CLI Threat Intelligence Report generator (Markdown & PDF).
