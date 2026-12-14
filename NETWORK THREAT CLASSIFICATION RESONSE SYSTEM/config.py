"""Central configuration, loaded from .env (see .env.example)."""
import os
from pathlib import Path
import secrets
import socket
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

LOGS_DIR = BASE_DIR / "logs"
REPORTS_DIR = BASE_DIR / "reports"
DB_PATH = BASE_DIR / "netguard.db"
ACCESS_LOG_PATH = LOGS_DIR / "access.log"
MODEL_PATH = BASE_DIR / "ml" / "model.joblib"                       # packet-flow ddos (MLP)
LOGIN_MODEL_PATH = BASE_DIR / "ml" / "login_behavior_model.joblib"  # brute force (GB/RF)
HTTP_FLOOD_MODEL_PATH = BASE_DIR / "ml" / "http_flood_model.joblib" # HTTP-flood ddos (GB/RF)
SQLI_MODEL_PATH = BASE_DIR / "ml" / "sqli_model.joblib"             # SQL injection (TF-IDF + stats)
SEQUENCE_MODEL_PATH = BASE_DIR / "ml" / "sequence_model.joblib"     # Temporal burst/stealth detector
STORE_DB_PATH = BASE_DIR / "webapp" / "store.db"

LOGS_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)


def _int(name, default):
    return int(os.getenv(name, default))


def _bool(name, default=False):
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _detect_lan_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return None


WEBAPP_PORT = _int("WEBAPP_PORT", 5000)
API_PORT = _int("API_PORT", 5050)

_raw_secret = os.getenv("SECRET_KEY", "").strip()
if not _raw_secret or _raw_secret == "netguard-demo-secret-key-change-me":
    SECRET_KEY = secrets.token_hex(32)
else:
    SECRET_KEY = _raw_secret

# Optional API key for NetGuard Core API mutating endpoints (/api/attack/*, /api/unblock/*, /api/wireshark/*)
NETGUARD_API_KEY = os.getenv("NETGUARD_API_KEY", "").strip()

# Trusted frontend origins
SHOP_FRONTEND_ORIGIN = os.getenv("SHOP_FRONTEND_ORIGIN", "http://localhost:5174")
CONSOLE_FRONTEND_ORIGIN = os.getenv("CONSOLE_FRONTEND_ORIGIN", "http://localhost:5173")

BLOCK_DURATION_SECONDS = _int("BLOCK_DURATION_SECONDS", 600)

# Allowlisted IPs that response_engine must never auto-block (plus host LAN IP)
_env_allow = {ip.strip() for ip in os.getenv("ALLOWLIST_IPS", "").split(",") if ip.strip()}
_lan_ip = _detect_lan_ip()
if _lan_ip:
    _env_allow.add(_lan_ip)
ALLOWLIST_IPS = frozenset(_env_allow)

# Log / PCAP retention limits
ACCESS_LOG_MAX_BYTES = _int("ACCESS_LOG_MAX_BYTES", 10 * 1024 * 1024)
PCAP_MAX_FILES = _int("PCAP_MAX_FILES", 50)

# Login-behavior ML engine (brute force)
LOGIN_LOOKBACK_SECONDS = _int("LOGIN_LOOKBACK_SECONDS", 120)
LOGIN_MIN_ATTEMPTS_TO_CLASSIFY = _int("LOGIN_MIN_ATTEMPTS_TO_CLASSIFY", 3)

# HTTP-flood ML engine (ddos, log-based)
HTTP_FLOOD_WINDOW_SECONDS = _int("HTTP_FLOOD_WINDOW_SECONDS", 10)
HTTP_FLOOD_MIN_REQUESTS_TO_CLASSIFY = _int("HTTP_FLOOD_MIN_REQUESTS_TO_CLASSIFY", 10)

SNIFF_INTERFACE = os.getenv("SNIFF_INTERFACE", "").strip() or None
ENABLE_FIREWALL_BLOCK = _bool("ENABLE_FIREWALL_BLOCK", True)
WIRESHARK_PATH = os.getenv("WIRESHARK_PATH", "").strip()

SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
SMTP_PORT = _int("SMTP_PORT", 587)
SMTP_USER = os.getenv("SMTP_USER", "").strip()
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "").strip()
ALERT_EMAIL_FROM = os.getenv("ALERT_EMAIL_FROM", "").strip()
ALERT_EMAIL_TO = os.getenv("ALERT_EMAIL_TO", "").strip()

SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "").strip()

REPORT_INTERVAL_MINUTES = _int("REPORT_INTERVAL_MINUTES", 60)
FLOW_WINDOW_SECONDS = _int("FLOW_WINDOW_SECONDS", 5)

# Enterprise Infrastructure
USE_POSTGRES = _bool("USE_POSTGRES", False)
POSTGRES_URL = os.getenv("POSTGRES_URL", "postgresql://netguard:netguard_password@localhost:5432/netguard_db")
REDIS_HOST = os.getenv("REDIS_HOST", "localhost").strip()
REDIS_PORT = _int("REDIS_PORT", 6379)
