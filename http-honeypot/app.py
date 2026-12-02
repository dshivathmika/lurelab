"""HoneyTrap HTTP Honeypot.

Simulates high-value web targets (/admin, /phpmyadmin, /wp-login.php, /.env, etc.),
captures request telemetry and credentials, classifies attacker intent, and writes
structured JSON lines for the enrichment pipeline.
"""

from __future__ import annotations

import base64
import html
import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

LOG_PATH = Path(os.getenv("HTTP_LOG_PATH", "/var/log/honeytrap/http.jsonl"))
SIMULATION_MODE = os.getenv("SIMULATION_MODE", "true").lower() == "true"
MAX_BODY_LOG_BYTES = 4096
_LOG_LOCK = threading.Lock()

LOGIN_PATHS = {
    "/",
    "/login",
    "/admin",
    "/admin/",
    "/admin/login",
    "/phpmyadmin",
    "/phpmyadmin/",
    "/phpmyadmin/index.php",
    "/pma",
    "/pma/",
    "/wp-login.php",
    "/xmlrpc.php",
}

EXPLOIT_PATTERNS = [
    re.compile(r"(\bunion\b.*\bselect\b|\bor\b\s+1\s*=\s*1|sleep\(|benchmark\()", re.IGNORECASE),
    re.compile(r"(\$\{jndi:|;\s*(wget|curl|sh|bash)\b|\|\s*(sh|bash|nc)\b|\$\(|`[^`]+`)", re.IGNORECASE),
    re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f)", re.IGNORECASE),
    re.compile(r"(php://input|eval-stdin\.php|/cgi-bin/|/actuator/env|/solr/admin)", re.IGNORECASE),
    re.compile(r"(<script\b|onerror\s*=|onload\s*=)", re.IGNORECASE),
]

SCANNER_UA_PATTERNS = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|nuclei|wpscan|feroxbuster|ffuf|curl/|python-requests|httpx|go-http-client)",
    re.IGNORECASE,
)

SCANNER_PATHS = {
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/wp-admin",
    "/wp-admin/",
    "/wp-config.php",
    "/wp-config.php.bak",
    "/backup.sql",
    "/db.sql",
    "/config.php",
    "/server-status",
    "/robots.txt",
    "/sitemap.xml",
    "/console",
}

app = FastAPI(title="Internal Operations Portal", docs_url=None, redoc_url=None, openapi_url=None)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _extract_client_ip(request: Request) -> str:
    """Resolve source IP; only honor X-Forwarded-For in local simulation mode."""
    if SIMULATION_MODE:
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            return xff.split(",")[0].strip()
    return request.client.host if request.client else "0.0.0.0"


def extract_credentials(
    headers: Dict[str, str], body_text: str, content_type: str
) -> Tuple[Optional[str], Optional[str]]:
    """Extract username/password from Basic Auth, form POSTs, JSON payloads, or XML-RPC."""
    auth_header = headers.get("authorization", "")
    if auth_header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_header.split(" ", 1)[1].strip()).decode("utf-8", errors="replace")
            if ":" in decoded:
                user, pwd = decoded.split(":", 1)
                return user[:128], pwd[:128]
        except Exception:
            pass

    if not body_text:
        return None, None

    user_keys = ("username", "user", "login", "log", "email", "pma_username", "usr")
    pass_keys = ("password", "pass", "pwd", "passwd", "pma_password", "secret")

    if "application/json" in content_type.lower():
        try:
            parsed = json.loads(body_text)
            if isinstance(parsed, dict):
                lower_map = {str(k).lower(): v for k, v in parsed.items()}
                u = next((str(lower_map[k]) for k in user_keys if k in lower_map and lower_map[k] is not None), None)
                p = next((str(lower_map[k]) for k in pass_keys if k in lower_map and lower_map[k] is not None), None)
                if u is not None or p is not None:
                    return (u[:128] if u else None), (p[:128] if p else None)
        except Exception:
            pass

    form = parse_qs(body_text, keep_blank_values=True)
    if form:
        lower_form = {k.lower(): v[0] for k, v in form.items() if v}
        u = next((lower_form[k] for k in user_keys if k in lower_form), None)
        p = next((lower_form[k] for k in pass_keys if k in lower_form), None)
        if u is not None or p is not None:
            return (u[:128] if u else None), (p[:128] if p else None)

    # WordPress XML-RPC wp.getUsersBlogs credential extraction
    if "<methodName>" in body_text and "<string>" in body_text:
        strings = re.findall(r"<value>\s*<string>([^<]*)</string>\s*</value>", body_text)
        if len(strings) >= 2:
            return strings[0][:128], strings[1][:128]

    return None, None


def classify_request(
    method: str,
    path: str,
    query: str,
    user_agent: str,
    body_text: str,
    username: Optional[str],
    password: Optional[str],
) -> str:
    """Classify HTTP traffic into exploit_attempt, brute_force, or scanner."""
    combined = f"{path}?{query} {body_text} {user_agent}"
    for pattern in EXPLOIT_PATTERNS:
        if pattern.search(combined):
            return "exploit_attempt"

    normalized_path = path.lower()
    if username is not None or password is not None:
        return "brute_force"
    if method.upper() == "POST" and normalized_path in LOGIN_PATHS:
        return "brute_force"

    if normalized_path in SCANNER_PATHS or SCANNER_UA_PATTERNS.search(user_agent or ""):
        return "scanner"

    return "scanner"


def _append_log(record: Dict[str, Any]) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with _LOG_LOCK:
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line)


def _render_admin_login(error_msg: str = "") -> str:
    err_html = f'<div class="err">{html.escape(error_msg)}</div>' if error_msg else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>OpsControl Admin Portal</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}}
.card{{background:#1e293b;padding:2rem;border-radius:8px;width:360px;box-shadow:0 10px 25px rgba(0,0,0,.4)}}
h1{{font-size:1.25rem;margin-top:0}}label{{display:block;margin:.75rem 0 .25rem;font-size:.875rem}}
input{{width:100%;padding:.5rem;border:1px solid #334155;border-radius:4px;background:#0f172a;color:#f8fafc;box-sizing:border-box}}
button{{margin-top:1rem;width:100%;padding:.6rem;background:#2563eb;color:#fff;border:none;border-radius:4px;cursor:pointer;font-weight:600}}
.err{{background:#7f1d1d;color:#fecaca;padding:.5rem;border-radius:4px;margin-bottom:.75rem;font-size:.85rem}}
</style></head><body><div class="card">
<h1>Prod-EU Internal Ops Console</h1>{err_html}
<form method="post" action="/admin/login">
<label>Username</label><input type="text" name="username" required>
<label>Password</label><input type="password" name="password" required>
<button type="submit">Sign In</button>
</form></div></body></html>"""


def _render_phpmyadmin_login(error_msg: str = "") -> str:
    err_html = f'<div class="error">{html.escape(error_msg)}</div>' if error_msg else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>phpMyAdmin 5.2.1</title>
<style>
body{{font-family:sans-serif;background:#f3f3f3;color:#333;display:flex;justify-content:center;padding-top:80px}}
.box{{background:#fff;border:1px solid #ccc;padding:24px;width:380px;border-radius:4px}}
h1{{font-size:1.3rem;margin-top:0;color:#444}}label{{display:block;margin-top:10px;font-size:.9rem}}
input{{width:100%;padding:6px;margin-top:4px;box-sizing:border-box}}
button{{margin-top:14px;padding:8px 16px;background:#4a7ebb;color:#fff;border:none;cursor:pointer}}
.error{{background:#ffe6e6;border:1px solid #c00;color:#900;padding:8px;margin-bottom:10px;font-size:.85rem}}
</style></head><body><div class="box">
<h1>Welcome to phpMyAdmin</h1>{err_html}
<form method="post" action="/phpmyadmin/index.php">
<label>Username:</label><input type="text" name="pma_username">
<label>Password:</label><input type="password" name="pma_password">
<label>Server choice:</label><input type="text" name="server" value="10.42.8.20">
<button type="submit">Log in</button>
</form></div></body></html>"""


def _render_wp_login(error_msg: str = "") -> str:
    err_html = f'<div id="login_error">{html.escape(error_msg)}</div>' if error_msg else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Log In &lsaquo; Corporate Portal &#8212; WordPress</title>
<style>
body{{background:#f0f0f1;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:flex;justify-content:center;padding-top:80px}}
#login{{width:320px}}form{{background:#fff;padding:24px;border:1px solid #c3c4c7}}
label{{display:block;font-size:14px;margin-bottom:4px}}input[type=text],input[type=password]{{width:100%;padding:6px;margin-bottom:14px;box-sizing:border-box}}
input[type=submit]{{background:#2271b1;color:#fff;border:none;padding:8px 14px;cursor:pointer}}
#login_error{{border-left:4px solid #d63638;background:#fff;padding:12px;margin-bottom:16px;font-size:13px}}
</style></head><body><div id="login">{err_html}
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<label for="user_login">Username or Email Address</label><input type="text" name="log" id="user_login">
<label for="user_pass">Password</label><input type="password" name="pwd" id="user_pass">
<input type="submit" name="wp-submit" value="Log In">
</form></div></body></html>"""


@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "http-honeypot"})


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"])
async def catch_all(request: Request, full_path: str) -> Response:
    raw_body = await request.body()
    body_text = raw_body[:MAX_BODY_LOG_BYTES].decode("utf-8", errors="replace")
    path = "/" + full_path if not full_path.startswith("/") else full_path
    query = request.url.query or ""
    headers = {k.lower(): v for k, v in request.headers.items()}
    user_agent = headers.get("user-agent", "")
    content_type = headers.get("content-type", "")
    src_ip = _extract_client_ip(request)
    username, password = extract_credentials(headers, body_text, content_type)
    classification = classify_request(
        method=request.method,
        path=path,
        query=query,
        user_agent=user_agent,
        body_text=body_text,
        username=username,
        password=password,
    )

    event = {
        "timestamp": _utc_now_iso(),
        "honeypot": "http-honeypot",
        "protocol": "http",
        "src_ip": src_ip,
        "src_port": request.client.port if request.client else 0,
        "dst_port": int(os.getenv("HTTP_HONEYPOT_INTERNAL_PORT", "8080")),
        "event_type": f"http_{classification}",
        "classification": classification,
        "method": request.method,
        "path": path,
        "query": query,
        "user_agent": user_agent[:512],
        "body": body_text,
        "username": username,
        "password": password,
        "headers": {
            "host": headers.get("host", ""),
            "content-type": content_type,
            "referer": headers.get("referer", ""),
            "x-forwarded-for": headers.get("x-forwarded-for", "") if SIMULATION_MODE else "",
        },
    }
    _append_log(event)

    common_headers = {"Server": "Apache/2.4.58 (Ubuntu)", "X-Powered-By": "PHP/8.2.12"}
    lower_path = path.lower()

    if lower_path in ("/", "/login", "/admin", "/admin/", "/admin/login"):
        if request.method == "POST":
            return HTMLResponse(
                _render_admin_login("Invalid username or password. This attempt has been logged."),
                status_code=401,
                headers=common_headers,
            )
        return HTMLResponse(_render_admin_login(), status_code=200, headers=common_headers)

    if lower_path in ("/phpmyadmin", "/phpmyadmin/", "/phpmyadmin/index.php", "/pma", "/pma/"):
        if request.method == "POST":
            return HTMLResponse(
                _render_phpmyadmin_login("#1045 Cannot log in to the MySQL server"),
                status_code=401,
                headers=common_headers,
            )
        return HTMLResponse(_render_phpmyadmin_login(), status_code=200, headers=common_headers)

    if lower_path in ("/wp-login.php", "/wp-admin", "/wp-admin/"):
        if request.method == "POST":
            return HTMLResponse(
                _render_wp_login("Error: The username or password you entered is incorrect."),
                status_code=401,
                headers=common_headers,
            )
        return HTMLResponse(_render_wp_login(), status_code=200, headers=common_headers)

    if lower_path == "/xmlrpc.php":
        return PlainTextResponse(
            '<?xml version="1.0"?><methodResponse><fault><value><struct>'
            "<member><name>faultCode</name><value><int>403</int></value></member>"
            "<member><name>faultString</name><value><string>Incorrect username or password.</string></value></member>"
            "</struct></value></fault></methodResponse>",
            status_code=200,
            media_type="application/xml",
            headers=common_headers,
        )

    if lower_path == "/robots.txt":
        return PlainTextResponse(
            "User-agent: *\nDisallow: /admin/\nDisallow: /phpmyadmin/\nDisallow: /backup/\n",
            status_code=200,
            headers=common_headers,
        )

    return JSONResponse(
        {"error": "Forbidden" if classification == "exploit_attempt" else "Not Found", "path": path},
        status_code=403 if classification == "exploit_attempt" else 404,
        headers=common_headers,
    )
