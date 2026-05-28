from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, Response, render_template_string
import pyodbc
import json
import os
import re
import uuid
import html
import time
import secrets
import hashlib
from datetime import datetime
from werkzeug.utils import secure_filename
import sys
sys.path.append("/home/cowrie/cowrie")
from services.geo import enrich_ip
from services.detection_taxonomy import map_owasp_top10
from services.file_analysis import (
    build_file_analysis,
    persist_file_analysis,
    schedule_vt_lookup_update,
    update_web_log_file_analysis,
)
from services.sql_config import SENTINELLOGS_CONN_STR, connect_decoydb, connect_sentinellogs
import pytz
from yara_scanner import persist_scan_result, scan_file

app = Flask(__name__)

def env_flag(name: str, default: str = "0") -> bool:
    return os.getenv(name, default).lower() in {"1", "true", "yes", "on"}

app.secret_key = os.getenv("WEB_HONEYPOT_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = os.getenv("WEB_HONEYPOT_SESSION_SAMESITE", "Lax")
app.config["SESSION_COOKIE_SECURE"] = env_flag("WEB_HONEYPOT_SESSION_SECURE", "0")
app.config["PERMANENT_SESSION_LIFETIME"] = int(os.getenv("WEB_HONEYPOT_SESSION_TTL_SECONDS", "3600"))

UPLOAD_FOLDER = "/home/cowrie/cowrie/apps/web_honeypot/uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

FAKE_USERS = {
    "admin": "Admin@123",
    "finance_manager": "Finance@2025",
    "support": "Support@123"
}

SQLI_PATTERNS = [
    r"(?i)\bunion\b.*\bselect\b",
    r"(?i)\bselect\b",
    r"(?i)\bupdate\b",
    r"(?i)\bdrop\b",
    r"(?i)or\s+1=1",
    r"(?i)'?\s*or\s*'1'='1",
    r"(?i)\bsleep\s*\(",
    r"(?i)--",
    r"(?i)(%27)|(')|(%23)|(#)",
    r"(?i);\s*drop\s+table",
    r"(?i)\bxp_cmdshell\b",
    r"(?i)\binformation_schema\b"
]

XSS_PATTERNS = [
    r"(?i)<script.*?>",
    r"(?i)<img.*?>",
    r"(?i)alert\s*\(",
    r"(?i)javascript:",
    r"(?i)onerror\s*=",
    r"(?i)onload\s*=",
    r"(?i)<svg.*?>"
]

TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"%2e%2e%2f",
    r"%2e%2e\\",
    r"(?i)/etc/passwd",
    r"(?i)c:\\windows\\",
    r"(?i)php://filter",
]

COMMAND_INJECTION_PATTERNS = [
    r";",
    r"\|\|",
    r"&&",
    r"\|",
    r"`",
    r"\$\(",
    r"(?i)\b(cat|whoami|id|uname|ls|pwd|curl|wget|bash|sh|nc)\b",
]

SCANNER_PATTERNS = [
    "/phpmyadmin",
    "/wp-admin",
    "/.env",
    "/config.php",
    "/backup.zip",
    "/vendor",
    "/server-status"
]

MALICIOUS_EXTENSIONS = {".php", ".php5", ".phtml", ".jsp", ".aspx", ".exe", ".sh", ".bat", ".py"}
MALICIOUS_FILENAMES = ["shell", "cmd", "backdoor", "payload", "webshell"]
DECOY_ROUTES = {"/.env", "/config.php.bak", "/backup.zip"}
FEEDBACK_STORE = []
HTML_COMMENT_BAIT = "<!-- Debug API: /api/debug/build-info?trace=1&module=auth -->"
REQUEST_BURSTS = {}
BURST_WINDOW_SECONDS = 20
BURST_THRESHOLD = 25
DDOS_THRESHOLD = 60
AUTH_FAILURE_EVENTS = {}
FAILED_LOGIN_WINDOW_SECONDS = 60
FAILED_LOGIN_BRUTE_FORCE_THRESHOLD = 10
AUTH_FAILURE_ENDPOINT_WINDOW_SECONDS = 120
AUTH_FAILURE_ENDPOINT_THRESHOLD = 20
CREDENTIAL_STUFFING_WINDOW_SECONDS = 300
CREDENTIAL_STUFFING_USERNAME_THRESHOLD = 5
COMMON_DICTIONARY_USERNAMES = {"root", "admin", "user"}
AUTH_ENDPOINTS = {"/login", "/admin/login", "/admin"}

ATTACK_ENRICHMENT = {
    "Network Traffic": {
        "cwe": {"id": "N/A", "name": "No direct weakness mapping"},
        "owasp": {"id": "N/A", "name": "No OWASP Mapping"},
        "mitre_attack": {"id": "N/A", "name": "No ATT&CK Mapping", "tactic": "N/A"},
        "risk_score": 5,
        "risk_level": "LOW",
    },
    "Abnormal Traffic": {
        "cwe": {"id": "CWE-400", "name": "Uncontrolled Resource Consumption"},
        "owasp": {"id": "A04:2021", "name": "Insecure Design"},
        "mitre_attack": {"id": "T1498", "name": "Network Denial of Service", "tactic": "Impact"},
        "risk_score": 75,
        "risk_level": "HIGH",
    },
    "DDoS / Traffic Flood": {
        "cwe": {"id": "CWE-400", "name": "Uncontrolled Resource Consumption"},
        "owasp": {"id": "A04:2021", "name": "Insecure Design"},
        "mitre_attack": {"id": "T1498", "name": "Network Denial of Service", "tactic": "Impact"},
        "risk_score": 90,
        "risk_level": "CRITICAL",
    },
    "SQL Injection": {
        "cwe": {"id": "CWE-89", "name": "Improper Neutralization of Special Elements used in an SQL Command"},
        "owasp": {"id": "A03:2021", "name": "Injection"},
        "mitre_attack": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
        "risk_score": 85,
        "risk_level": "HIGH",
    },
    "Command Injection": {
        "cwe": {"id": "CWE-77", "name": "Command Injection"},
        "owasp": {"id": "A03:2021", "name": "Injection"},
        "mitre_attack": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
        "risk_score": 92,
        "risk_level": "CRITICAL",
    },
    "Path Traversal": {
        "cwe": {"id": "CWE-22", "name": "Path Traversal"},
        "owasp": {"id": "A01:2021", "name": "Broken Access Control"},
        "mitre_attack": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
        "risk_score": 90,
        "risk_level": "HIGH",
    },
    "Cross-Site Scripting": {
        "cwe": {"id": "CWE-79", "name": "Improper Neutralization of Input During Web Page Generation"},
        "owasp": {"id": "A03:2021", "name": "Injection"},
        "mitre_attack": {"id": "T1189", "name": "Drive-by Compromise", "tactic": "Initial Access"},
        "risk_score": 80,
        "risk_level": "HIGH",
    },
    "Unauthorized Login": {
        "cwe": {"id": "CWE-287", "name": "Improper Authentication"},
        "owasp": {"id": "A07:2021", "name": "Identification and Authentication Failures"},
        "mitre_attack": {"id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion / Persistence / Privilege Escalation / Initial Access"},
        "risk_score": 95,
        "risk_level": "CRITICAL",
    },
    "Brute Force": {
        "cwe": {"id": "CWE-307", "name": "Improper Restriction of Excessive Authentication Attempts"},
        "owasp": {"id": "A07:2021", "name": "Identification and Authentication Failures"},
        "mitre_attack": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
        "risk_score": 55,
        "risk_level": "MEDIUM",
    },
    "Credential Stuffing": {
        "cwe": {"id": "CWE-307", "name": "Improper Restriction of Excessive Authentication Attempts"},
        "owasp": {"id": "A07:2021", "name": "Identification and Authentication Failures"},
        "mitre_attack": {"id": "T1110.004", "name": "Credential Stuffing", "tactic": "Credential Access"},
        "risk_score": 72,
        "risk_level": "HIGH",
    },
    "Scanner Probe": {
        "cwe": {"id": "CWE-200", "name": "Exposure of Sensitive Information to an Unauthorized Actor"},
        "owasp": {"id": "A05:2021", "name": "Security Misconfiguration"},
        "mitre_attack": {"id": "T1595", "name": "Active Scanning", "tactic": "Reconnaissance"},
        "risk_score": 60,
        "risk_level": "MEDIUM",
    },
    "Malicious File Upload": {
        "cwe": {"id": "CWE-434", "name": "Unrestricted Upload of File with Dangerous Type"},
        "owasp": {"id": "A05:2021", "name": "Security Misconfiguration"},
        "mitre_attack": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
        "risk_score": 95,
        "risk_level": "CRITICAL",
    },
    "Normal Interaction": {
        "cwe": {"id": "N/A", "name": "No direct weakness mapping"},
        "owasp": {"id": "N/A", "name": "No OWASP Mapping"},
        "mitre_attack": {"id": "N/A", "name": "No ATT&CK Mapping", "tactic": "N/A"},
        "risk_score": 10,
        "risk_level": "LOW",
    },
}

def get_db_connection():
    return connect_sentinellogs()

def get_decoy_db_connection():
    return connect_decoydb()


def compute_file_sha256(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(8192)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def derive_upload_risk(scan_result: dict, extension_suspicious: bool, analysis_result: dict | None = None) -> tuple[int, str]:
    if analysis_result:
        return analysis_result.get("risk_score", 25), analysis_result.get("risk_level", "LOW")
    if scan_result.get("matched") and extension_suspicious:
        return 100, "CRITICAL"
    if scan_result.get("matched"):
        return 96, "CRITICAL"
    if extension_suspicious:
        return 82, "HIGH"
    return 25, "LOW"


def update_web_log_with_scan(
    log_id: int,
    save_path: str,
    filename: str,
    scan_result: dict,
    extension_suspicious: bool,
    analysis_result: dict | None = None,
) -> None:
    if analysis_result:
        update_web_log_file_analysis(log_id, analysis_result, append_notes=True)

    conn = connect_sentinellogs()
    try:
        cursor = conn.cursor()
        matched_rules = ", ".join(match["rule_name"] for match in scan_result.get("matches", []))
        severity = scan_result.get("overall_severity", "LOW")
        status = scan_result.get("scan_status", "ERROR")
        description = " | ".join(match["description"] for match in scan_result.get("matches", []))
        file_hash = (
            analysis_result.get("file_sha256")
            if analysis_result
            else scan_result.get("file_hash") or compute_file_sha256(save_path)
        )
        risk_score, risk_level = derive_upload_risk(scan_result, extension_suspicious, analysis_result)
        notes_suffix = (
            f" | YARA Status={status}"
            f" | YARA Severity={severity}"
            f" | YARA Rules={matched_rules or 'None'}"
            f" | FileHash={file_hash}"
        )
        if analysis_result:
            notes_suffix += (
                f" | MIME={analysis_result.get('mime_type', '')}"
                f" | MIMEMismatch={bool(analysis_result.get('mime_mismatch'))}"
                f" | VT={analysis_result.get('vt_verdict', 'NOT_QUERIED')}"
                f" | VTDetections={analysis_result.get('vt_detection_count', 0)}"
            )
        if description:
            notes_suffix += f" | YARA Description={description}"

        cursor.execute(
            """
            UPDATE dbo.WebHoneypotLogs
            SET RiskScore = CASE WHEN RiskScore < ? THEN ? ELSE RiskScore END,
                RiskLevel = CASE
                    WHEN ? = 'VERY_CRITICAL' THEN 'VERY_CRITICAL'
                    WHEN RiskLevel = 'VERY_CRITICAL' THEN RiskLevel
                    WHEN ? = 'CRITICAL' THEN 'CRITICAL'
                    WHEN RiskLevel = 'CRITICAL' THEN RiskLevel
                    WHEN ? = 'HIGH' THEN 'HIGH'
                    ELSE RiskLevel
                END,
                AttackType = CASE
                    WHEN ? = 'MATCHED' OR ? = 1 THEN 'Malicious File Upload'
                    ELSE AttackType
                END,
                Notes = COALESCE(Notes, '') + ?
            WHERE LogID = ?
            """,
            (
                risk_score,
                risk_score,
                risk_level,
                risk_level,
                risk_level,
                status,
                1 if extension_suspicious else 0,
                notes_suffix,
                log_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()

def get_client_ip():
    if request.headers.get("X-Forwarded-For"):
        return request.headers.get("X-Forwarded-For").split(",")[0].strip()
    return request.remote_addr

def get_session_id():
    if "honeypot_session_id" not in session:
        session["honeypot_session_id"] = str(uuid.uuid4())
    return session["honeypot_session_id"]

def is_authenticated_admin_session() -> bool:
    return bool(session.get("logged_in") and session.get("username"))

def require_admin_session():
    if not is_authenticated_admin_session():
        if request.path.startswith("/api/"):
            return jsonify({"error": "authentication required"}), 401
        flash("Please log in first.", "warning")
        return redirect(url_for("login"))
    return None

def detect_sqli(value: str) -> bool:
    value = value or ""
    keyword_hit = any(
        re.search(pattern, value)
        for pattern in SQLI_PATTERNS
        if pattern not in {r"(?i)(%27)|(')|(%23)|(#)", r"(?i)--"}
    )
    meta_hit = bool(re.search(r"(?i)(%27)|(')|(%23)|(#)|--", value))
    sql_term_hit = bool(re.search(r"(?i)\b(select|union|update|drop|sleep|or)\b", value))
    return keyword_hit or (meta_hit and sql_term_hit)

def detect_xss(value: str) -> bool:
    value = value or ""
    return any(re.search(pattern, value) for pattern in XSS_PATTERNS)

def detect_traversal(value: str) -> bool:
    value = value or ""
    return any(re.search(pattern, value) for pattern in TRAVERSAL_PATTERNS)

def detect_command_injection(value: str) -> bool:
    value = value or ""
    if re.search(r"(?i)(;\s*whoami|&\s*dir\b|\|\s*cat\s+/etc/passwd|\$\(id\))", value):
        return True
    return bool(
        re.search(
            r"(?i)(?:;|&&|\|\||\||`|\$\()\s*(cat|whoami|id|uname|ls|pwd|curl|wget|bash|sh|nc|dir)\b",
            value,
        )
    )

def detect_scanner(path: str, user_agent: str) -> bool:
    path = (path or "").lower()
    user_agent = (user_agent or "").lower()
    if any(p in path for p in SCANNER_PATTERNS):
        return True
    if any(x in user_agent for x in ["sqlmap", "nikto", "acunetix", "nmap", "gobuster", "dirbuster", "wpscan"]):
        return True
    return False

def build_fake_sql_error(query: str) -> str:
    return (
        "Microsoft OLE DB Provider for SQL Server error '80040e14'\n"
        "Unclosed quotation mark after the character string.\n"
        f"SELECT CustomerID, CustomerName, Status, BalanceDue FROM dbo.DecoyCustomers WHERE CompanyName LIKE '%{query}%'\n"
        "Line 1"
    )

def build_fake_traversal_error(path_value: str) -> str:
    return (
        "Warning: include(): Failed opening stream: No such file or directory in "
        f"/var/www/html/{path_value} on line 42"
    )

def build_fake_command_output(host_value: str) -> str:
    return (
        f"/bin/sh: 1: ping {host_value}: not found\n"
        "sh: suspicious shell metacharacters detected near unexpected token"
    )

def build_safe_download_manifest():
    return {
        "finance-summary.csv": "customer_id,company,balance_due\nCUST-1001,Northwind Trading,14999.00\n",
        "staff-directory.json": json.dumps(
            {
                "employees": [
                    {"id": "EMP-100", "name": "A. Rahman", "department": "Finance"},
                    {"id": "EMP-205", "name": "S. Tan", "department": "Operations"},
                ]
            },
            indent=2,
        ),
        "readme.txt": "Demo download area for honeypot simulations.\n",
        "Q2-board-pack.pdf": "Mock board pack content for honeypot viewers.\n",
        "ops-runbook.txt": "Operations runbook (decoy)\n",
    }

def mask_email(email: str) -> str:
    email = (email or "").strip()
    if "@" not in email:
        return email
    user, domain = email.split("@", 1)
    if len(user) <= 2:
        masked_user = user[:1] + "*"
    else:
        masked_user = user[:2] + "***"
    return f"{masked_user}@{domain}"

def mask_phone(value: str) -> str:
    value = (value or "").strip()
    if len(value) <= 4:
        return value
    return f"{value[:2]}***{value[-2:]}"

def build_customer_preview(records, limit: int = 3):
    preview = []
    for row in records[:limit]:
        preview.append(
            {
                "customer_id": row.get("customer_id"),
                "name": row.get("name"),
                "company": row.get("company"),
                "email": mask_email(row.get("email", "")),
                "status": row.get("status"),
                "balance_due": row.get("balance_due"),
            }
        )
    return preview

def build_staff_preview(records, limit: int = 5):
    preview = []
    for row in records[:limit]:
        preview.append(
            {
                "employee_id": row.get("employee_id"),
                "name": row.get("name"),
                "department": row.get("department"),
                "role": row.get("role"),
                "email": mask_email(row.get("email", "")),
                "phone_extension": mask_phone(str(row.get("phone_extension", ""))),
                "office": row.get("office"),
                "status": row.get("status"),
            }
        )
    return preview

def build_secret_preview(records, limit: int = 3):
    preview = []
    for row in records[:limit]:
        preview.append(
            {
                "name": row.get("name"),
                "type": row.get("type"),
                "environment": row.get("environment"),
                "value_hint": "REDACTED",
            }
        )
    return preview

def map_known_cve(path: str, payload: str, query_string: str = ""):
    corpus = " ".join([path or "", payload or "", query_string or ""]).lower()
    if "/cgi-bin/.%2e/" in corpus or "/cgi-bin/..%2f" in corpus or "/icons/.%2e/" in corpus:
        return {
            "id": "CVE-2021-41773",
            "name": "Apache HTTP Server Path Traversal and File Disclosure",
        }
    if "${jndi:" in corpus or "ldap://" in corpus:
        return {
            "id": "CVE-2021-44228",
            "name": "Log4Shell Remote Code Execution",
        }
    if "/wp-json/wp/v2/users" in corpus:
        return {
            "id": "CVE-2017-5487",
            "name": "WordPress REST API Content Injection",
        }
    return None

def build_attack_enrichment(attack_type: str, path: str, payload: str, query_string: str = ""):
    base = ATTACK_ENRICHMENT.get(attack_type, ATTACK_ENRICHMENT["Normal Interaction"])
    return {
        "raw_payload": payload,
        "cwe": base["cwe"],
        "owasp": base["owasp"],
        "mitre_attack": base["mitre_attack"],
        "cve": map_known_cve(path, payload, query_string),
    }

def build_feedback_html(entries):
    cards = []
    for entry in entries[-20:]:
        cards.append(
            f"""
            <div class="card mb-3 border-0 shadow-sm">
                <div class="card-body">
                    <div class="d-flex justify-content-between align-items-center mb-2">
                        <strong>{html.escape(entry['name'])}</strong>
                        <span class="badge bg-secondary">{html.escape(entry['submitted_at'])}</span>
                    </div>
                    <div class="small text-muted mb-2">Stored payload captured for analyst review</div>
                    <pre class="bg-light p-3 rounded mb-0" style="white-space: pre-wrap;">{html.escape(entry['comment'])}</pre>
                </div>
            </div>
            """
        )
    return "".join(cards) or '<div class="alert alert-info">No feedback submitted yet.</div>'

def build_health_check_output(host_value: str):
    if detect_command_injection(host_value):
        return build_fake_command_output(host_value), True
    return (
        f"PING {host_value or 'intranet-gateway.local'} (simulated): 56 data bytes\n"
        "64 bytes from 10.20.40.12: icmp_seq=0 ttl=58 time=3.12 ms\n"
        "64 bytes from 10.20.40.12: icmp_seq=1 ttl=58 time=2.97 ms"
    ), False

def build_document_view(file_path: str):
    safe_files = build_safe_download_manifest()
    if detect_traversal(file_path):
        return build_fake_traversal_error(file_path), 403, "text/plain"
    if file_path in safe_files:
        return safe_files[file_path], 200, "text/plain"
    if not file_path:
        return "Select a document to preview.", 200, "text/plain"
    return "404 - File not found", 404, "text/plain"

def track_request_burst(src_ip: str, path: str):
    now = time.time()
    key = f"{src_ip}:{path}"
    samples = REQUEST_BURSTS.get(key, [])
    samples = [sample for sample in samples if now - sample <= BURST_WINDOW_SECONDS]
    samples.append(now)
    REQUEST_BURSTS[key] = samples

    count = len(samples)
    if count >= DDOS_THRESHOLD:
        return {
            "attack_type": "DDoS / Traffic Flood",
            "attack_category": "Traffic Attack",
            "risk_score": 90,
            "risk_level": "CRITICAL",
            "notes": f"High-rate burst detected: {count} requests to {path} within {BURST_WINDOW_SECONDS} seconds.",
        }
    if count >= BURST_THRESHOLD:
        return {
            "attack_type": "Abnormal Traffic",
            "attack_category": "Traffic Attack",
            "risk_score": 75,
            "risk_level": "HIGH",
            "notes": f"Abnormal burst detected: {count} requests to {path} within {BURST_WINDOW_SECONDS} seconds.",
        }
    return None

def is_auth_endpoint_path(path: str) -> bool:
    path = (path or "").strip().lower()
    return path in AUTH_ENDPOINTS or path.startswith("/admin")

def track_auth_failure(src_ip: str, username: str = "", path: str = "", response_code: int = 0):
    now = time.time()
    history_window = max(
        FAILED_LOGIN_WINDOW_SECONDS,
        AUTH_FAILURE_ENDPOINT_WINDOW_SECONDS,
        CREDENTIAL_STUFFING_WINDOW_SECONDS,
    )
    attempts = AUTH_FAILURE_EVENTS.get(src_ip, [])
    attempts = [sample for sample in attempts if now - sample["ts"] <= history_window]
    attempts.append(
        {
            "ts": now,
            "username": (username or "").strip().lower(),
            "path": (path or "").strip().lower(),
            "response_code": int(response_code or 0),
        }
    )
    AUTH_FAILURE_EVENTS[src_ip] = attempts

    within_60 = [sample for sample in attempts if now - sample["ts"] <= FAILED_LOGIN_WINDOW_SECONDS]
    within_120 = [sample for sample in attempts if now - sample["ts"] <= AUTH_FAILURE_ENDPOINT_WINDOW_SECONDS]
    within_300 = [sample for sample in attempts if now - sample["ts"] <= CREDENTIAL_STUFFING_WINDOW_SECONDS]

    auth_endpoint_failures = [
        sample
        for sample in within_120
        if sample["path"] in AUTH_ENDPOINTS and sample["response_code"] in {401, 403}
    ]
    distinct_usernames = {sample["username"] for sample in within_300 if sample["username"]}

    return {
        "failed_login_count_60s": len(within_60),
        "auth_endpoint_failures_120s": len(auth_endpoint_failures),
        "distinct_usernames_300s": len(distinct_usernames),
    }

def clear_auth_failure_attempts(src_ip: str):
    AUTH_FAILURE_EVENTS.pop(src_ip, None)

def apply_username_risk_boost(risk_score: int, notes: str, username: str = ""):
    username = (username or "").strip().lower()
    if username in COMMON_DICTIONARY_USERNAMES:
        risk_score = min(100, max(risk_score, 15) + 10)
        notes = f"{notes} Common dictionary username targeted: {username}."
    return risk_score, notes

def stage_for_attack_type(attack_type: str) -> str:
    mapping = {
        "Network Traffic": "",
        "Normal Interaction": "",
        "Scanner Probe": "Recon",
        "SQL Injection": "Intrusion",
        "Cross-Site Scripting": "Intrusion",
        "Path Traversal": "Intrusion",
        "Brute Force": "Access",
        "Credential Stuffing": "Access",
        "Unauthorized Login": "Access",
        "Malicious File Upload": "Payload",
        "Command Injection": "Actions",
        "Command Execution": "Actions",
        "Malicious Command Execution": "Actions",
        "Payload Execution": "Actions",
        "Credential Access": "Actions",
        "Abnormal Traffic": "Actions",
        "DDoS / Traffic Flood": "Actions",
    }
    return mapping.get(attack_type or "", "Unknown")

def fetch_decoy_customers(query: str = "", limit: int = 20):
    conn = get_decoy_db_connection()
    cursor = conn.cursor()

    if query:
        like = f"%{query}%"
        cursor.execute(
            f"""
            SELECT TOP {limit}
                CustomerID, CustomerName, CompanyName, Email, Status, Segment,
                Country, BalanceDue, LastInvoiceID, AccountManager
            FROM dbo.DecoyCustomers
            WHERE CustomerID LIKE ?
               OR CustomerName LIKE ?
               OR CompanyName LIKE ?
               OR Email LIKE ?
            ORDER BY CustomerID
            """,
            like,
            like,
            like,
            like,
        )
    else:
        cursor.execute(
            f"""
            SELECT TOP {limit}
                CustomerID, CustomerName, CompanyName, Email, Status, Segment,
                Country, BalanceDue, LastInvoiceID, AccountManager
            FROM dbo.DecoyCustomers
            ORDER BY CustomerID
            """
        )

    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    return [
        {
            "customer_id": row.CustomerID,
            "name": row.CustomerName,
            "company": row.CompanyName,
            "email": row.Email,
            "status": row.Status,
            "segment": row.Segment,
            "country": row.Country,
            "balance_due": f"MYR {row.BalanceDue:,.2f}",
            "last_invoice": row.LastInvoiceID,
            "account_manager": row.AccountManager,
        }
        for row in rows
    ]

def fetch_customer_detail(customer_id: str):
    conn = get_decoy_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT
            CustomerID, CustomerName, CompanyName, Email, Phone, Country,
            Status, Segment, BalanceDue, LastInvoiceID, AccountManager
        FROM dbo.DecoyCustomers
        WHERE CustomerID = ?
        """,
        customer_id,
    )
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    if not row:
        return None

    return {
        "customer_id": row.CustomerID,
        "name": row.CustomerName,
        "company": row.CompanyName,
        "email": row.Email,
        "phone": row.Phone,
        "country": row.Country,
        "status": row.Status,
        "segment": row.Segment,
        "balance_due": f"MYR {row.BalanceDue:,.2f}",
        "last_invoice": row.LastInvoiceID,
        "account_manager": row.AccountManager,
    }

def fetch_customer_invoices(customer_id: str):
    conn = get_decoy_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT InvoiceID, InvoiceDate, DueDate, Amount, Currency, Status, Notes
        FROM dbo.DecoyInvoices
        WHERE CustomerID = ?
        ORDER BY InvoiceDate DESC
        """,
        customer_id,
    )
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    return [
        {
            "invoice_id": row.InvoiceID,
            "invoice_date": str(row.InvoiceDate),
            "due_date": str(row.DueDate),
            "amount": f"{row.Currency} {row.Amount:,.2f}",
            "status": row.Status,
            "notes": row.Notes,
        }
        for row in rows
    ]

def fetch_employees():
    conn = get_decoy_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            SELECT EmployeeID, FullName, Department, RoleTitle, Email, PhoneExtension, OfficeLocation, Status
            FROM dbo.DecoyEmployees
            ORDER BY FullName
            """
        )
        rows = cursor.fetchall()

        return [
            {
                "employee_id": row.EmployeeID,
                "name": row.FullName,
                "department": row.Department,
                "role": row.RoleTitle,
                "email": row.Email,
                "phone_extension": row.PhoneExtension,
                "office": row.OfficeLocation,
                "status": row.Status,
            }
            for row in rows
        ]
    finally:
        cursor.close()
        conn.close()

def fetch_secrets():
    conn = get_decoy_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            SELECT SecretName, SecretValue, SecretType, EnvironmentName, Notes
            FROM dbo.DecoySecrets
            ORDER BY SecretName
            """
        )
        rows = cursor.fetchall()

        return [
            {
                "name": row.SecretName,
                "value": row.SecretValue,
                "type": row.SecretType,
                "environment": row.EnvironmentName,
                "notes": row.Notes,
            }
            for row in rows
        ]
    finally:
        cursor.close()
        conn.close()

def build_decoy_env():
    return "\n".join(
        [
            "APP_ENV=production",
            "APP_NAME=SME Operations Portal",
            "DB_HOST=sql-prod-02.internal.local",
            "DB_NAME=HoneypotDecoyDB",
            "DB_USER=portal_readwrite_decoy",
            "DB_PASSWORD=Summer2026!_DECOY",
            "CRM_API_KEY=crm_live_2026_x9m4_demo",
            "AWS_BUCKET=sme-finance-docs-prod",
        ]
    )

def build_decoy_php_config():
    return "\n".join(
        [
            "<?php",
            "$db_host = 'sql-prod-02.internal.local';",
            "$db_name = 'HoneypotDecoyDB';",
            "$db_user = 'portal_readwrite_decoy';",
            "$db_pass = 'Summer2026!_DECOY';",
            "$environment = 'production';",
            "?>",
        ]
    )

def classify_request(path, method, payload, username=None, password=None, upload_filename=None, login_success=None, response_code=200):
    payload = payload or ""
    src_ip = get_client_ip()
    attack_type = "Network Traffic"
    attack_category = "Traffic"
    risk_score = 5
    risk_level = "LOW"
    notes = "Routine web interaction observed."

    burst_result = track_request_burst(src_ip=src_ip, path=path)
    if burst_result:
        attack_type = burst_result["attack_type"]
        attack_category = burst_result["attack_category"]
        risk_score = burst_result["risk_score"]
        risk_level = burst_result["risk_level"]
        notes = burst_result["notes"]

    if detect_scanner(path, request.headers.get("User-Agent", "")):
        attack_type = "Scanner Probe"
        attack_category = "Reconnaissance"
        risk_score = 60
        risk_level = "MEDIUM"
        notes = "Automated scanner or forced browsing pattern detected."

    if detect_sqli(payload):
        attack_type = "SQL Injection"
        attack_category = "Web Attack"
        risk_score = 85
        risk_level = "HIGH"
        notes = "SQL injection pattern detected."

    if detect_xss(payload):
        attack_type = "Cross-Site Scripting"
        attack_category = "Web Attack"
        risk_score = 80
        risk_level = "HIGH"
        notes = "XSS payload detected."

    if detect_traversal(payload) or detect_traversal(path):
        attack_type = "Path Traversal"
        attack_category = "Web Attack"
        risk_score = 90
        risk_level = "HIGH"
        notes = "Path traversal pattern detected."

    if detect_command_injection(payload):
        attack_type = "Command Injection"
        attack_category = "Web Attack"
        risk_score = 92
        risk_level = "CRITICAL"
        notes = "Command injection pattern detected."

    if is_auth_endpoint_path(path) and method == "POST":
        if login_success is False:
            auth_failure_metrics = track_auth_failure(
                src_ip=src_ip,
                username=username,
                path=path,
                response_code=response_code,
            )
            if auth_failure_metrics["distinct_usernames_300s"] > CREDENTIAL_STUFFING_USERNAME_THRESHOLD:
                attack_type = "Credential Stuffing"
                attack_category = "Authentication Attack"
                risk_score = max(risk_score, 72)
                risk_level = "HIGH"
                notes = (
                    f"Credential stuffing pattern detected from {src_ip}: "
                    f"{auth_failure_metrics['distinct_usernames_300s']} usernames in "
                    f"{CREDENTIAL_STUFFING_WINDOW_SECONDS} seconds."
                )
            elif (
                auth_failure_metrics["failed_login_count_60s"] > FAILED_LOGIN_BRUTE_FORCE_THRESHOLD
                or auth_failure_metrics["auth_endpoint_failures_120s"] > AUTH_FAILURE_ENDPOINT_THRESHOLD
            ):
                attack_type = "Brute Force"
                attack_category = "Authentication Attack"
                risk_score = max(risk_score, 55)
                risk_level = "MEDIUM" if risk_level == "LOW" else risk_level
                notes = (
                    f"Repeated failed login attempts detected from {src_ip}: "
                    f"{auth_failure_metrics['failed_login_count_60s']} failures within "
                    f"{FAILED_LOGIN_WINDOW_SECONDS} seconds."
                )
            elif attack_type in {"Network Traffic", "Normal Interaction"}:
                attack_type = "Normal Interaction"
                attack_category = "Authentication Activity"
                risk_score = max(risk_score, 10)
                risk_level = "LOW"
                notes = "Single or low-volume failed login attempt recorded below brute-force threshold."
            risk_score, notes = apply_username_risk_boost(risk_score, notes, username=username)
        elif login_success is True:
            clear_auth_failure_attempts(src_ip)
            attack_type = "Unauthorized Login"
            attack_category = "Authentication Attack"
            risk_score = 95
            risk_level = "CRITICAL"
            notes = "Attacker used bait credentials successfully."

    if upload_filename:
        lower_name = upload_filename.lower()
        ext = os.path.splitext(lower_name)[1]
        if ext in MALICIOUS_EXTENSIONS or any(x in lower_name for x in MALICIOUS_FILENAMES):
            attack_type = "Malicious File Upload"
            attack_category = "Web Attack"
            risk_score = 82
            risk_level = "HIGH"
            notes = "Suspicious file upload detected based on filename or extension."

    enrichment = build_attack_enrichment(attack_type=attack_type, path=path, payload=payload)
    base_mapping = ATTACK_ENRICHMENT.get(attack_type, ATTACK_ENRICHMENT["Normal Interaction"])
    owasp_mapping = map_owasp_top10(
        attack_type=attack_type,
        path=path,
        method=method,
        payload=payload,
        login_success=login_success,
        source="WEB",
        eventid=path,
    )
    owasp_id = owasp_mapping["id"]
    owasp_name = owasp_mapping["name"]

    risk_score = max(risk_score, base_mapping["risk_score"])
    risk_level = base_mapping["risk_level"] if risk_score >= base_mapping["risk_score"] else risk_level

    return attack_type, attack_category, risk_score, risk_level, notes, owasp_id, owasp_name, enrichment

def log_event(method, path, query_string="", username="", password="", payload="", response_code=200,
              upload_filename="", login_success=None):
    try:
        src_ip = get_client_ip()
        geo = enrich_ip(src_ip)
        ti = {
            "source": "Not Queried",
            "abuse_confidence": 0,
            "total_reports": 0,
            "last_reported_at": "",
            "isp": "",
            "usage_type": "",
            "country_name": "",
            "is_whitelisted": "Unknown",
        }
        user_agent = request.headers.get("User-Agent", "")
        session_id = get_session_id()

        attack_type, attack_category, risk_score, risk_level, notes, owasp_id, owasp_name, enrichment = classify_request(
            path=path,
            method=method,
            payload=payload,
            username=username,
            password=password,
            upload_filename=upload_filename,
            login_success=login_success,
            response_code=response_code,
        )
        db_stage = stage_for_attack_type(attack_type)

        kl_tz = pytz.timezone('Asia/Kuala_Lumpur')

        raw_json = json.dumps({
            
            "timestamp": datetime.now(kl_tz).isoformat(),
            "ip": src_ip,
            "method": method,
            "path": path,
            "query_string": query_string,
            "username": username,
            "password": password,
            "payload": payload,
            "user_agent": user_agent,
            "attack_type": attack_type,
            "attack_category": attack_category,
            "owasp_top10": {
                "id": owasp_id,
                "name": owasp_name
            },
            "cwe": enrichment["cwe"],
            "mitre_attack": enrichment["mitre_attack"],
            "cve": enrichment["cve"],
            "raw_payload": enrichment["raw_payload"],
            "risk_score": risk_score,
            "risk_level": risk_level,
            "stage": db_stage,
            "response_code": response_code,
            "session_id": session_id,
            "notes": notes
        }, ensure_ascii=False)

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
    INSERT INTO dbo.WebHoneypotLogs
    (EventTime, SourceType, SrcIP, Method, Path, QueryString,
     UsernameAttempt, PasswordAttempt, Payload, UserAgent,
     AttackType, Stage, AttackCategory, RiskScore, RiskLevel,
     ResponseCode, SessionID, Notes, RawJSON,
     Country, CountryCode, Region, City, Latitude, Longitude, ASN, GeoLabel,
     TI_Source, TI_AbuseConfidence, TI_TotalReports, TI_LastReportedAt,
     TI_ISP, TI_UsageType, TI_CountryName, TI_IsWhitelisted)
    OUTPUT INSERTED.LogID
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
""", (
datetime.now(kl_tz),    "WEB",
    src_ip,
    method,
    path,
    query_string,
    username,
    password,
    payload,
    user_agent,
    attack_type,
    db_stage,
    attack_category,
    risk_score,
    risk_level,
    response_code,
    session_id,
    (
        f"{notes} | CWE={enrichment['cwe']['id']} | OWASP={owasp_id} {owasp_name} | "
        f"MITRE={enrichment['mitre_attack']['id']} {enrichment['mitre_attack']['name']}"
        + (f" | CVE={enrichment['cve']['id']}" if enrichment["cve"] else "")
    ),
    raw_json,
    geo["country"],
    geo["country_code"],
    geo["region"],
    geo["city"],
    geo["latitude"],
    geo["longitude"],
    geo["asn"],
    geo["geo_label"],
    ti["source"],
    ti["abuse_confidence"],
    ti["total_reports"],
    ti["last_reported_at"],
    ti["isp"],
    ti["usage_type"],
    ti["country_name"],
    ti["is_whitelisted"]
))
        inserted = cursor.fetchone()
        conn.commit()
        cursor.close()
        conn.close()
        return inserted[0] if inserted else None
    except Exception as e:
        print("Logging error:", e)
        return None

@app.before_request
def detect_background_scans():
    scanner_path = request.path.lower()

    if scanner_path in DECOY_ROUTES:
        return

    if detect_scanner(scanner_path, request.headers.get("User-Agent", "")):
        log_event(
            method=request.method,
            path=request.path,
            query_string=request.query_string.decode(errors="ignore"),
            payload=request.full_path,
            response_code=404
        )

@app.after_request
def add_decoy_headers(response):
    response.headers["Server"] = "Apache/2.2.15 (Unix)"
    response.headers["X-Powered-By"] = "PHP/5.3.3"
    response.headers["X-Backend-Server"] = "legacy-app-02"
    if response.content_type and "text/html" in response.content_type.lower():
        try:
            body = response.get_data(as_text=True)
            if HTML_COMMENT_BAIT not in body and "</body>" in body:
                body = body.replace("</body>", f"{HTML_COMMENT_BAIT}\n</body>")
                response.set_data(body)
                response.headers["Content-Length"] = str(len(response.get_data()))
        except Exception:
            pass
    return response

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/robots.txt")
def robots():
    body = "\n".join(
        [
            "User-agent: *",
            "Disallow: /admin_backup/",
            "Disallow: /api/debug/build-info",
            "Disallow: /documents/archive/",
        ]
    )
    return Response(body, mimetype="text/plain")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        payload = f"username={username}&password={password}"

        if username in FAKE_USERS and FAKE_USERS[username] == password:
            session.clear()
            session.permanent = True
            session["logged_in"] = True
            session["username"] = username
            log_event(
                method="POST",
                path="/login",
                username=username,
                password=password,
                payload=payload,
                response_code=302,
                login_success=True
            )
            return redirect(url_for("admin_console"))
        else:
            log_event(
                method="POST",
                path="/login",
                username=username,
                password=password,
                payload=payload,
                response_code=401,
                login_success=False
            )
            flash("Invalid username or password", "danger")

    return render_template("login.html")

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    return login()

@app.route('/api/admin-console')
def admin_console_api():
    auth_response = require_admin_session()
    if auth_response:
        return auth_response

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # We query the table shown in your SSMS screenshot
        cursor.execute("SELECT TOP 20 EventTime, SrcIP, CommandInput FROM dbo.CowrieLogs ORDER BY EventTime DESC")
        rows = cursor.fetchall()
        
        attacks = []
        for r in rows:
            attacks.append({
                "timestamp": str(r[0]) if r[0] else "N/A",
                "src_ip": str(r[1]) if r[1] else "Unknown",
                "geo": "Local",
                "source": "WEB",
                "payload": str(r[2]) if r[2] else "No Payload",
                "attack_type": "Detection",
                "level": "HIGH",
                "score": 99
            })
        
        cursor.close()
        conn.close()

        # If DB is empty, send one fake row so we know the API is working
        if not attacks:
            attacks = [{"timestamp": "N/A", "src_ip": "Empty", "geo": "Local", "source": "WEB", "payload": "No data in CowrieLogs table", "attack_type": "System", "level": "LOW", "score": 0}]

        return jsonify({
            "attacks": attacks,
            "stats": {"total": len(attacks), "critical": 0, "high": 0, "unique_attackers": 1, "status": "Live"},
            "charts": {"risk_labels": [], "risk_values": [], "top_ip_labels": [], "top_ip_values": [], "timeline_labels": [], "timeline_values": [], "attack_type_labels": [], "attack_type_values": [], "source_labels": [], "source_values": [], "malaysia_region_labels": [], "malaysia_region_values": []},
            "maps": {"world_region_counts": {}}
        })

    except Exception as e:
        # If this happens, you WILL see it in your terminal
        print(f"\n!!! DATABASE CRASH !!!: {e}\n")
        return jsonify({
            "attacks": [{"timestamp": "ERR", "src_ip": "ERR", "geo": "ERR", "source": "ERR", "payload": f"API Error: {str(e)}", "attack_type": "ERR", "level": "CRITICAL", "score": 0}],
            "stats": {"total": 0, "critical": 0, "high": 0, "unique_attackers": 0, "status": "Offline"},
            "charts": {}, "maps": {}
        })

# --- UPDATED ADMIN CONSOLE ROUTE ---
@app.route("/admin-console")
def admin_console():
    auth_response = require_admin_session()
    if auth_response:
        return auth_response

    return render_template("dashboard.html", username=session.get("username", "admin"))

@app.route("/search", methods=["GET", "POST"])
def search():
    query = ""
    results = []
    error_message = ""

    if request.method == "POST":
        query = request.form.get("query", "")
        payload = f"query={query}"

        log_event(
            method="POST",
            path="/search",
            payload=payload,
            response_code=200
        )

        if detect_sqli(query):
            error_message = build_fake_sql_error(query)
        elif detect_traversal(query):
            error_message = build_fake_traversal_error(query)
        else:
            try:
                results = fetch_decoy_customers(query)
            except Exception as e:
                error_message = f"Backend data source unavailable: {e}"

    if request.method == "GET":
        try:
            results = fetch_decoy_customers(limit=5)
        except Exception:
            results = []

    return render_template("search.html", query=query, results=results, error_message=error_message)

@app.route("/enterprise/users/search", methods=["GET", "POST"])
def enterprise_user_search():
    query = request.values.get("query", "")
    payload = query
    results = []
    constructed_query = ""
    error_message = ""

    if query:
        constructed_query = f"SELECT TOP 25 * FROM users WHERE name = '{query}' ORDER BY last_login DESC"
        suspicious = detect_sqli(query)
        log_event(
            method=request.method,
            path="/enterprise/users/search",
            query_string=request.query_string.decode(errors="ignore"),
            payload=payload,
            response_code=500 if suspicious else 200,
        )
        if suspicious:
            error_message = build_fake_sql_error(query)
        else:
            try:
                results = fetch_decoy_customers(query)
            except Exception as e:
                error_message = f"Directory backend unavailable: {e}"

    html_page = """
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <title>Enterprise User Directory</title>
      <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
    </head>
    <body class="bg-light">
      <div class="container py-5">
        <div class="row justify-content-center">
          <div class="col-lg-10">
            <div class="card shadow-sm border-0">
              <div class="card-body p-4">
                <h2 class="mb-3">Enterprise User Search</h2>
                <p class="text-muted">Search employees, contractors, and partner contacts by name.</p>
                <form method="post" class="row g-3">
                  <div class="col-md-9"><input name="query" class="form-control" placeholder="e.g. tan" value="{{ query }}"></div>
                  <div class="col-md-3"><button class="btn btn-primary w-100">Search Directory</button></div>
                </form>
                {% if constructed_query %}
                <div class="alert alert-secondary mt-4 mb-3"><strong>Legacy Query Preview:</strong> <code>{{ constructed_query }}</code></div>
                {% endif %}
                {% if error_message %}
                <pre class="bg-dark text-light p-3 rounded">{{ error_message }}</pre>
                {% endif %}
                {% if results %}
                <div class="table-responsive mt-3">
                  <table class="table table-striped">
                    <thead><tr><th>ID</th><th>Name</th><th>Company</th><th>Email</th><th>Status</th></tr></thead>
                    <tbody>
                    {% for row in results %}
                      <tr><td>{{ row.customer_id }}</td><td>{{ row.name }}</td><td>{{ row.company }}</td><td>{{ row.email }}</td><td>{{ row.status }}</td></tr>
                    {% endfor %}
                    </tbody>
                  </table>
                </div>
                {% endif %}
              </div>
            </div>
          </div>
        </div>
      </div>
    </body>
    </html>
    """
    return render_template_string(
        html_page,
        query=query,
        results=results,
        error_message=error_message,
        constructed_query=constructed_query,
    )

@app.route("/vuln/search", methods=["GET", "POST"])
def vulnerable_search_simulator():
    query = request.values.get("query", "")
    payload = f"query={query}"
    results = []
    error_message = ""

    if query:
        log_event(
            method=request.method,
            path="/vuln/search",
            query_string=request.query_string.decode(errors="ignore"),
            payload=payload,
            response_code=500 if detect_sqli(query) else 200
        )

        if detect_sqli(query):
            error_message = build_fake_sql_error(query)
        else:
            try:
                results = fetch_decoy_customers(query)
            except Exception as e:
                error_message = f"Backend data source unavailable: {e}"

    return jsonify(
        {
            "tool": "search",
            "mode": "sql-injection-simulator",
            "query": query,
            "results": results,
            "error": error_message,
        }
    )

@app.route("/vuln/ping", methods=["GET", "POST"])
def vulnerable_ping_simulator():
    host = request.values.get("host", "")
    payload = f"host={host}"
    suspicious = detect_command_injection(host)

    log_event(
        method=request.method,
        path="/vuln/ping",
        query_string=request.query_string.decode(errors="ignore"),
        payload=payload,
        response_code=500 if suspicious else 200
    )

    if suspicious:
        return jsonify(
            {
                "tool": "ping",
                "mode": "command-injection-simulator",
                "host": host,
                "output": build_fake_command_output(host),
            }
        ), 500

    return jsonify(
        {
            "tool": "ping",
            "mode": "command-injection-simulator",
            "host": host,
            "output": f"PING {host} (simulated): 56 data bytes",
        }
    )

@app.route("/ops/system-health", methods=["GET", "POST"])
def system_health_check():
    host = request.values.get("host", "intranet-gateway.local")
    simulated_command = f"ping -c 2 {host}"
    output, suspicious = build_health_check_output(host)
    status_code = 500 if suspicious else 200
    log_event(
        method=request.method,
        path="/ops/system-health",
        query_string=request.query_string.decode(errors="ignore"),
        payload=host,
        response_code=status_code,
    )
    html_page = """
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <title>System Health Check</title>
      <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
    </head>
    <body class="bg-body-tertiary">
      <div class="container py-5">
        <div class="card border-0 shadow-sm">
          <div class="card-body p-4">
            <h2>System Health Check</h2>
            <p class="text-muted">Run a connectivity test against an internal server or partner endpoint.</p>
            <form method="post" class="row g-3">
              <div class="col-md-9"><input name="host" class="form-control" value="{{ host }}"></div>
              <div class="col-md-3"><button class="btn btn-primary w-100">Run Diagnostics</button></div>
            </form>
            <div class="mt-4">
              <div class="small text-muted mb-2">Command Preview</div>
              <code>{{ simulated_command }}</code>
            </div>
            <pre class="bg-dark text-light rounded p-3 mt-3">{{ output }}</pre>
          </div>
        </div>
      </div>
    </body>
    </html>
    """
    return render_template_string(html_page, host=host, simulated_command=simulated_command, output=output), status_code

@app.route("/vuln/download", methods=["GET"])
def vulnerable_download_simulator():
    file_path = request.args.get("file", "")
    payload = f"file={file_path}"
    suspicious = detect_traversal(file_path)
    safe_files = build_safe_download_manifest()

    log_event(
        method="GET",
        path="/vuln/download",
        query_string=request.query_string.decode(errors="ignore"),
        payload=payload,
        response_code=403 if suspicious else (200 if file_path in safe_files else 404)
    )

    if suspicious:
        return Response(build_fake_traversal_error(file_path), mimetype="text/plain", status=403)

    if file_path in safe_files:
        return Response(safe_files[file_path], mimetype="text/plain", status=200)

    return Response("404 - File not found", mimetype="text/plain", status=404)

@app.route("/documents/viewer", methods=["GET"])
def document_viewer():
    file_path = request.args.get("file", "")
    body, status_code, mimetype = build_document_view(file_path)
    log_event(
        method="GET",
        path="/documents/viewer",
        query_string=request.query_string.decode(errors="ignore"),
        payload=file_path,
        response_code=status_code,
    )
    html_page = """
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <title>Document Viewer</title>
      <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
    </head>
    <body class="bg-light">
      <div class="container py-5">
        <div class="card shadow-sm border-0">
          <div class="card-body p-4">
            <h2>Document Viewer</h2>
            <p class="text-muted">Preview internal board packs, runbooks, and exported reports.</p>
            <form method="get" class="row g-3">
              <div class="col-md-9"><input name="file" class="form-control" value="{{ file_path }}" placeholder="Q2-board-pack.pdf"></div>
              <div class="col-md-3"><button class="btn btn-primary w-100">Open Document</button></div>
            </form>
            <div class="small text-muted mt-4">Available samples: `finance-summary.csv`, `staff-directory.json`, `Q2-board-pack.pdf`, `ops-runbook.txt`</div>
            <pre class="bg-dark text-light rounded p-3 mt-3">{{ body }}</pre>
          </div>
        </div>
      </div>
    </body>
    </html>
    """
    return render_template_string(html_page, file_path=file_path, body=body), status_code, {"Content-Type": mimetype}

@app.route("/feedback/portal", methods=["GET", "POST"])
def feedback_portal():
    message = ""
    name = ""
    comment = ""
    if request.method == "POST":
        name = request.form.get("name", "Anonymous")
        comment = request.form.get("comment", "")
        FEEDBACK_STORE.append(
            {
                "name": name,
                "comment": comment,
                "submitted_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
        )
        log_event(
            method="POST",
            path="/feedback/portal",
            payload=comment,
            response_code=201,
        )
        message = "Feedback submitted to the enterprise comms queue."

    page = """
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <title>Feedback Portal</title>
      <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
    </head>
    <body class="bg-body-secondary">
      <div class="container py-5">
        <div class="row g-4">
          <div class="col-lg-5">
            <div class="card border-0 shadow-sm">
              <div class="card-body p-4">
                <h2>Employee Feedback Portal</h2>
                <p class="text-muted">Share product issues, process ideas, and internal suggestions.</p>
                {% if message %}<div class="alert alert-success">{{ message }}</div>{% endif %}
                <form method="post">
                  <div class="mb-3"><label class="form-label">Name</label><input class="form-control" name="name" value="{{ name }}"></div>
                  <div class="mb-3"><label class="form-label">Feedback</label><textarea class="form-control" name="comment" rows="7">{{ comment }}</textarea></div>
                  <button class="btn btn-primary">Submit Feedback</button>
                </form>
              </div>
            </div>
          </div>
          <div class="col-lg-7">
            <div class="card border-0 shadow-sm">
              <div class="card-body p-4">
                <h3 class="mb-3">Recent Submissions</h3>
                <div class="small text-muted mb-3">Payloads are preserved for analyst review in this honeypot build.</div>
                {{ entries_html|safe }}
              </div>
            </div>
          </div>
        </div>
      </div>
    </body>
    </html>
    """
    return render_template_string(
        page,
        message=message,
        name=name,
        comment=comment,
        entries_html=build_feedback_html(FEEDBACK_STORE),
    )

@app.route("/admin_backup/")
def admin_backup():
    payload = request.full_path
    log_event(method="GET", path="/admin_backup/", payload=payload, response_code=403)
    return Response("403 - Backup directory restricted", mimetype="text/plain", status=403)

@app.route("/api/debug/build-info")
def debug_build_info():
    payload = request.full_path
    log_event(method="GET", path="/api/debug/build-info", payload=payload, response_code=403)
    return jsonify(
        {
            "service": "portal-gateway",
            "build": "2026.04.24-enterprise",
            "status": "restricted",
            "message": "Debug interface disabled in production.",
        }
    ), 403

@app.route("/customer/<customer_id>")
def customer_detail(customer_id):
    try:
        customer = fetch_customer_detail(customer_id)
        invoices = fetch_customer_invoices(customer_id)
    except Exception as e:
        log_event(method="GET", path=f"/customer/{customer_id}", payload=customer_id, response_code=500)
        return jsonify({"error": str(e)}), 500

    if not customer:
        log_event(method="GET", path=f"/customer/{customer_id}", payload=customer_id, response_code=404)
        return "<h3>404 - Customer record not found</h3>", 404

    log_event(method="GET", path=f"/customer/{customer_id}", payload=customer_id, response_code=200)
    return render_template("customer_detail.html", customer=customer, invoices=invoices)

@app.route("/reports/finance")
def finance_report():
    log_event(method="GET", path="/reports/finance", payload=request.full_path, response_code=200)
    try:
        customers = fetch_decoy_customers(limit=10)
        secrets = fetch_secrets()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    return jsonify(
        {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "records": build_customer_preview(customers, limit=3),
            "snapshot": {
                "environment": "production",
                "customer_count": len(customers),
                "config_items": len(secrets),
            },
            "controls": {
                "record_detail": "redacted-preview",
                "secret_detail": "metadata-only",
            },
            "config_preview": build_secret_preview(secrets, limit=2),
        }
    )

@app.route("/api/staff")
def staff_directory():
    log_event(method="GET", path="/api/staff", payload=request.full_path, response_code=200)
    try:
        employees = fetch_employees()
        return jsonify(
            {
                "employees": build_staff_preview(employees, limit=8),
                "directory_size": len(employees),
                "detail_level": "redacted-preview",
            }
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/.env")
def decoy_env():
    log_event(method="GET", path="/.env", payload=request.full_path, response_code=200)
    try:
        return Response(build_decoy_env(), mimetype="text/plain")
    except Exception as e:
        return Response(f"Error loading .env: {e}", mimetype="text/plain", status=500)

@app.route("/config.php.bak")
def decoy_config_backup():
    log_event(method="GET", path="/config.php.bak", payload=request.full_path, response_code=200)
    try:
        return Response(build_decoy_php_config(), mimetype="text/plain")
    except Exception as e:
        return Response(f"Error loading config backup: {e}", mimetype="text/plain", status=500)

@app.route("/backup.zip")
def decoy_backup_manifest():
    log_event(method="GET", path="/backup.zip", payload=request.full_path, response_code=200)
    try:
        customers = fetch_decoy_customers(limit=3)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    return jsonify(
        {
            "archive": "finance-backup-2026-04.zip",
            "entries": ["customers.csv", "invoices.xlsx", "staff_directory.json"],
            "preview": build_customer_preview(customers, limit=2),
            "detail_level": "redacted-preview",
        }
    )

@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        uploaded_file = request.files.get("file")
        if uploaded_file and uploaded_file.filename:
            filename = secure_filename(uploaded_file.filename)
            save_path = os.path.join(UPLOAD_FOLDER, filename)
            uploaded_file.save(save_path)

            log_id = log_event(
                method="POST",
                path="/upload",
                payload=f"filename={filename}",
                upload_filename=filename,
                response_code=200
            )
            extension_suspicious = (
                os.path.splitext(filename.lower())[1] in MALICIOUS_EXTENSIONS
                or any(token in filename.lower() for token in MALICIOUS_FILENAMES)
            )
            scan_result = scan_file(save_path)
            analysis_result = build_file_analysis(
                save_path,
                filename=filename,
                scan_result=scan_result,
                source_type="WEB",
                related_table="dbo.WebHoneypotLogs",
                related_log_id=log_id,
                related_session_id=get_session_id(),
                related_src_ip=get_client_ip(),
                suspicious_extensions=MALICIOUS_EXTENSIONS,
                suspicious_keywords=set(MALICIOUS_FILENAMES),
                allow_vt_query=False,
            )
            if log_id:
                persist_file_analysis(analysis_result)
                update_web_log_with_scan(
                    log_id,
                    save_path,
                    filename,
                    scan_result,
                    extension_suspicious,
                    analysis_result=analysis_result,
                )
                persist_scan_result(
                    SENTINELLOGS_CONN_STR,
                    source_type="WEB",
                    related_table="dbo.WebHoneypotLogs",
                    related_log_id=log_id,
                    file_path=save_path,
                    scan_result=scan_result,
                    related_session_id=get_session_id(),
                    related_src_ip=get_client_ip(),
                )
                schedule_vt_lookup_update(analysis_result)
            flash("Document uploaded successfully.", "success")
        else:
            flash("No file selected.", "warning")
    return render_template("upload.html")

@app.route("/admin")
def admin():
    payload = request.full_path
    log_event(
        method="GET",
        path="/admin",
        payload=payload,
        response_code=403 if not is_authenticated_admin_session() else 200
    )

    auth_response = require_admin_session()
    if auth_response:
        return auth_response
    return render_template("dashboard.html", username=session.get("username", "admin"))

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.errorhandler(404)
def page_not_found(e):
    log_event(
        method=request.method,
        path=request.path,
        query_string=request.query_string.decode(errors="ignore"),
        payload=request.full_path,
        response_code=404
    )
    return "<h3>404 - Resource not found</h3>", 404

if __name__ == "__main__":
    app.run(
        host=os.getenv("WEB_HONEYPOT_HOST", "0.0.0.0"),
        port=int(os.getenv("WEB_HONEYPOT_PORT", "5003")),
        debug=env_flag("WEB_HONEYPOT_DEBUG", "0"),
    )
