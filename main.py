import re
import html
import time
import secrets
import posixpath
import urllib.parse
from datetime import datetime
from collections import defaultdict, deque
from fastapi import FastAPI, Request, Response, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
import httpx

app = FastAPI(title="WAF")
security = HTTPBasic()
templates = Jinja2Templates(directory="templates")

BACKEND_URL = "http://127.0.0.1:8080"
ADMIN_USER = "admin"
ADMIN_PASS = "swag"

TRUST_PROXY = False
RISK_BLOCK_THRESHOLD = 60
BAN_SCORE_THRESHOLD = 150
BAN_DURATION = 3600
MAX_BODY_SIZE = 2 * 1024 * 1024  # 2 MB

STATIC_EXTENSIONS = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".webp", ".mp4", ".map"
)

ip_risk_accumulated = defaultdict(int)
banned_ips = {}
recent_requests = deque(maxlen=50)
ip_timestamps = defaultdict(lambda: deque(maxlen=40))
ip_404_timestamps = defaultdict(lambda: deque(maxlen=20))
stats = {"total_requests": 0, "blocked_requests": 0}

BAD_BOTS = [
    "sqlmap", "nikto", "nmap", "masscan", "dirbuster",
    "gobuster", "wfuzz", "acunetix", "nessus", "burpsuite",
    "curl", "python-requests", "httpx", "go-http-client", "ffuf", "feroxbuster", "dirsearch"
]

SENSITIVE_FILES = (
    "/etc/passwd", "/etc/shadow", "/proc/self", "win.ini", "boot.ini",
    ".env", ".git/", ".htaccess", "wp-config.php", "id_rsa", ".sqlite", ".db"
)

FUZZER_WORDLIST_MARKERS = (
    ".bak", ".old", ".swp", ".save", ".orig", "~",
    "phpinfo", "server-status", "server-info", ".ds_store",
    "web-inf", "meta-inf", "elmah.axd", "trace.axd",
    "actuator", "swagger-ui", "api-docs", "graphql", "console"
)


def normalize_payload(raw: str) -> str:
    if not raw:
        return ""
    step1 = urllib.parse.unquote_plus(raw)
    step2 = urllib.parse.unquote_plus(step1)
    step3 = html.unescape(step2)
    cleaned = re.sub(r"/\*.*?\*/", "", step3)
    return cleaned


def check_path_traversal(raw_path: str, raw_query: str) -> tuple[bool, str]:
    for target in (raw_path, raw_query):
        decoded = normalize_payload(target).replace("\\", "/")
        if "../" in decoded or decoded.endswith(".."):
            return True, "Path Traversal (Directory Escape)"

        normalized = posixpath.normpath("/" + decoded.lstrip("/"))
        if normalized.startswith("/..") or any(sf in decoded.lower() for sf in SENSITIVE_FILES):
            return True, "Path Traversal / Sensitive File Access"
    return False, ""


def analyze_request(ip: str, method: str, raw_path: str, raw_query: str, headers: dict, body: str) -> tuple[int, list[str]]:
    score = 0
    reasons = []
    now = time.time()
    path_lower = raw_path.lower()
    is_static = path_lower.endswith(STATIC_EXTENSIONS) and not raw_query

    if not is_static:
        ip_timestamps[ip].append(now)

    ua = headers.get("user-agent", "")
    ua_lower = ua.lower()

    if not ua:
        score += 45
        reasons.append("Missing User-Agent")
    elif any(bot in ua_lower for bot in BAD_BOTS):
        score += 100
        reasons.append("Known Scanner / Fuzzer Tool")
    elif "mozilla/5.0" in ua_lower:
        if not headers.get("accept"):
            score += 35
            reasons.append("Fuzzer Fingerprint (Missing Accept)")
        if not headers.get("accept-language"):
            score += 25
            reasons.append("Headless / Spoofed Browser")

    is_pt, pt_reason = check_path_traversal(raw_path, raw_query)
    if is_pt:
        score += 100
        reasons.append(pt_reason)

    combined_raw = f"{raw_path} {raw_query} {body} {headers.get('cookie', '')} {headers.get('referer', '')}"
    norm = normalize_payload(combined_raw)

    if any(marker in path_lower for marker in FUZZER_WORDLIST_MARKERS):
        score += 45
        reasons.append("Fuzzer Dictionary Probe")

    recent_404s = [t for t in ip_404_timestamps[ip] if now - t <= 15.0]
    if len(recent_404s) >= 10:
        score += 85
        reasons.append(f"Directory Fuzzing ({len(recent_404s)} 404s/15s)")
    elif len(recent_404s) >= 5:
        score += 40
        reasons.append(f"Suspicious 404 Rate ({len(recent_404s)} 404s/15s)")

    if re.search(r"(.)\1{24,}", norm):
        score += 65
        reasons.append("Fuzzer Buffer Overflow / Canary String")

    if re.search(r"['\"<>%;)(&+]{6,}", norm):
        score += 75
        reasons.append("Fuzzer Special-Char Polyglot")

    sqli_patterns = [
        (r"(?i)\bunion\s+(all\s+)?select\b", 85, "SQLi: UNION SELECT"),
        (r"(?i)('|\")\s*(or|and)\s+('|\")?\w+('|\")?\s*=\s*('|\")?\w+", 75, "SQLi: Tautology"),
        (r"(?i)\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(", 90, "SQLi: Time-Based Blind"),
        (r"(?i)\b(information_schema|@@version|load_file|into\s+outfile)\b", 85, "SQLi: DB Enumeration"),
        (r"(?i)(select|update|delete|drop|insert)\s+.*?\s+(from|set|into|table)\b", 35, "Suspicious SQL Keywords")
    ]
    for pattern, pts, label in sqli_patterns:
        if re.search(pattern, norm):
            score += pts
            reasons.append(label)

    xss_patterns = [
        (r"(?i)<\s*script[^>]*>", 90, "XSS: <script> tag"),
        (r"(?i)\bon(error|load|mouseover|focus|click|input)\s*=", 80, "XSS: Event Handler"),
        (r"(?i)(javascript:|vbscript:|data:text/html)", 80, "XSS: Malicious URI"),
        (r"(?i)(document\.cookie|window\.location|eval\s*\(|alert\s*\()", 65, "XSS: JS Payload")
    ]
    for pattern, pts, label in xss_patterns:
        if re.search(pattern, norm):
            score += pts
            reasons.append(label)

    ssti_patterns = [
        (r"(\{\{.*?\}\}|\{%.*?%\}|\$\{.*?\}|#\{.*?\})", 75, "SSTI: Template Syntax"),
        (r"(?i)(__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__)", 95, "SSTI: Python Sandbox Escape"),
        (r"(?i)\b(lipsum|cycler|joiner|namespace|config\.items)\b", 85, "SSTI: Jinja2 Object"),
        (r"(?i)(T\(java\.lang\.Runtime\)|freemarker\.template)", 90, "SSTI: Java Template Injection")
    ]
    for pattern, pts, label in ssti_patterns:
        if re.search(pattern, norm):
            score += pts
            reasons.append(label)

    if re.search(r"(?i)(;|\||&&|\$\(|`)\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|python|perl|php)\b", norm):
        score += 95
        reasons.append("Command Injection (RCE)")

    recon_paths = ("wp-admin", "phpmyadmin", "admin", "backup", ".sql", "config", "shell", "cmd")
    if any(r in path_lower for r in recon_paths):
        score += 25
        reasons.append("Reconnaissance / Admin Probe")

    if not is_static:
        hits_10s = len([t for t in ip_timestamps[ip] if now - t <= 10.0])
        if hits_10s > 25:
            score += 70
            reasons.append(f"HTTP Flood ({hits_10s} reqs/10s)")
        elif hits_10s > 12:
            score += 30
            reasons.append(f"High Request Rate ({hits_10s} reqs/10s)")

    return score, reasons


def verify_admin(credentials: HTTPBasicCredentials = Depends(security)):
    is_user_ok = secrets.compare_digest(credentials.username, ADMIN_USER)
    is_pass_ok = secrets.compare_digest(credentials.password, ADMIN_PASS)
    if not (is_user_ok and is_pass_ok):
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username


def is_banned(ip: str) -> bool:
    if ip in banned_ips:
        if time.time() < banned_ips[ip]:
            return True
        del banned_ips[ip]
        ip_risk_accumulated[ip] = 0
    return False


def log_request(ip: str, method: str, full_path: str, ua: str, score: int, reasons: list[str], status: int):
    verdict = ", ".join(reasons) if reasons else "Normal Traffic"
    recent_requests.appendleft({
        "time": datetime.now().strftime("%H:%M:%S"),
        "ip": ip,
        "method": method,
        "path": full_path[:70],
        "ua": (ua[:55] + "...") if len(ua) > 55 else (ua or "-"),
        "score": score,
        "prediction": verdict,
        "status": status
    })


@app.get("/_waf_admin", response_class=HTMLResponse)
async def admin_panel(request: Request, username: str = Depends(verify_admin)):
    now = time.time()
    active_bans = []
    for ip, exp in list(banned_ips.items()):
        rem = int(exp - now)
        if rem > 0:
            active_bans.append({"ip": ip, "remaining": rem})
        else:
            del banned_ips[ip]

    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={
            "stats": stats,
            "active_bans": active_bans,
            "requests": list(recent_requests)
        }
    )


@app.post("/_waf_admin/ban")
async def manual_ban(ip: str = Form(...), duration: int = Form(...), username: str = Depends(verify_admin)):
    banned_ips[ip.strip()] = time.time() + duration
    return RedirectResponse(url="/_waf_admin", status_code=303)


@app.post("/_waf_admin/unban")
async def manual_unban(ip: str = Form(...), username: str = Depends(verify_admin)):
    ip = ip.strip()
    banned_ips.pop(ip, None)
    ip_risk_accumulated[ip] = 0
    return RedirectResponse(url="/_waf_admin", status_code=303)


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
async def waf_proxy(request: Request, path: str):
    stats["total_requests"] += 1

    if TRUST_PROXY and request.headers.get("X-Forwarded-For"):
        client_ip = request.headers.get("X-Forwarded-For").split(",")[0].strip()
    else:
        client_ip = request.client.host

    raw_path = request.url.path
    raw_query = str(request.url.query)
    full_path = raw_path + (f"?{raw_query}" if raw_query else "")
    ua = request.headers.get("User-Agent", "")

    if is_banned(client_ip):
        stats["blocked_requests"] += 1
        log_request(client_ip, request.method, full_path, ua, 999, ["Banned IP"], 403)
        return Response(content="Access Denied: IP temporarily banned.", status_code=403)

    content_length = request.headers.get("Content-Length")
    if content_length and content_length.isdigit() and int(content_length) > MAX_BODY_SIZE:
        stats["blocked_requests"] += 1
        log_request(client_ip, request.method, full_path, ua, 100, ["Payload Too Large"], 413)
        return Response(content="Payload Too Large", status_code=413)

    body_bytes = await request.body()
    if len(body_bytes) > MAX_BODY_SIZE:
        stats["blocked_requests"] += 1
        log_request(client_ip, request.method, full_path, ua, 100, ["Payload Too Large"], 413)
        return Response(content="Payload Too Large", status_code=413)

    body_str = body_bytes.decode("utf-8", errors="ignore")
    headers_lower = {k.lower(): v for k, v in request.headers.items()}

    score, reasons = analyze_request(client_ip, request.method, raw_path, raw_query, headers_lower, body_str)

    if score >= RISK_BLOCK_THRESHOLD:
        stats["blocked_requests"] += 1
        ip_risk_accumulated[client_ip] += score
        if ip_risk_accumulated[client_ip] >= BAN_SCORE_THRESHOLD:
            banned_ips[client_ip] = time.time() + BAN_DURATION
            reasons.append("Auto-Banned")

        log_request(client_ip, request.method, full_path, ua, score, reasons, 403)
        return Response(content="Access Denied: Request blocked by WAF.", status_code=403)

    target_url = f"{BACKEND_URL}{raw_path}"
    if raw_query:
        target_url += f"?{raw_query}"

    fwd_headers = dict(request.headers)
    fwd_headers.pop("host", None)

    async with httpx.AsyncClient() as client:
        try:
            backend_resp = await client.request(
                method=request.method,
                url=target_url,
                headers=fwd_headers,
                content=body_bytes,
                follow_redirects=False
            )
            if backend_resp.status_code == 404:
                ip_404_timestamps[client_ip].append(time.time())

            log_request(client_ip, request.method, full_path, ua, score, reasons, backend_resp.status_code)
            resp_headers = dict(backend_resp.headers)
            resp_headers.pop("content-encoding", None)
            resp_headers.pop("transfer-encoding", None)
            return Response(
                content=backend_resp.content,
                status_code=backend_resp.status_code,
                headers=resp_headers
            )
        except httpx.RequestError:
            log_request(client_ip, request.method, full_path, ua, score, reasons + ["Backend Error"], 502)
            return Response(content="Bad Gateway: Backend is unreachable.", status_code=502)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
