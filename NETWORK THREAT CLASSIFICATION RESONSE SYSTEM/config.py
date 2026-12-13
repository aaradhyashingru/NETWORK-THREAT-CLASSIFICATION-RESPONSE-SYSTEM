"""Central configuration, loaded from .env (see .env.example)."""
import os
from pathlib import Path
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


WEBAPP_PORT = _int("WEBAPP_PORT", 5000)
API_PORT = _int("API_PORT", 5050)
SECRET_KEY = os.getenv("SECRET_KEY", "netguard-demo-secret-key-change-me")

# CORS fallback origin for the ShopNest React app (shop/) -- only used if
# it's accessed without going through Vite's dev-server proxy, which is
# the normal path and doesn't need this at all.
SHOP_FRONTEND_ORIGIN = os.getenv("SHOP_FRONTEND_ORIGIN", "http://localhost:5174")

BLOCK_DURATION_SECONDS = _int("BLOCK_DURATION_SECONDS", 600)

# Login-behavior ML engine (brute force): how far back to look for a
# per-IP attempt history, and the minimum number of attempts before the
# model is trusted to classify (too few samples makes the engineered
# features meaningless).
LOGIN_LOOKBACK_SECONDS = _int("LOGIN_LOOKBACK_SECONDS", 120)
LOGIN_MIN_ATTEMPTS_TO_CLASSIFY = _int("LOGIN_MIN_ATTEMPTS_TO_CLASSIFY", 3)

# HTTP-flood ML engine (ddos, log-based): same idea, but over ALL requests
# per IP rather than just /login attempts, with a much shorter window
# since a flood is a fast, high-volume event.
HTTP_FLOOD_WINDOW_SECONDS = _int("HTTP_FLOOD_WINDOW_SECONDS", 10)
HTTP_FLOOD_MIN_REQUESTS_TO_CLASSIFY = _int("HTTP_FLOOD_MIN_REQUESTS_TO_CLASSIFY", 10)

SNIFF_INTERFACE = os.getenv("SNIFF_INTERFACE", "").strip() or None
ENABLE_FIREWALL_BLOCK = _bool("ENABLE_FIREWALL_BLOCK", True)

SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
SMTP_PORT = _int("SMTP_PORT", 587)
SMTP_USER = os.getenv("SMTP_USER", "").strip()
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "").strip()
ALERT_EMAIL_FROM = os.getenv("ALERT_EMAIL_FROM", "").strip()
ALERT_EMAIL_TO = os.getenv("ALERT_EMAIL_TO", "").strip()

SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "").strip()

REPORT_INTERVAL_MINUTES = _int("REPORT_INTERVAL_MINUTES", 60)

# Packet-flow ML engine (ddos, packet-based): how often (seconds) to
# aggregate packet flows into feature windows and score them.
FLOW_WINDOW_SECONDS = _int("FLOW_WINDOW_SECONDS", 5)


# Phase 3: Enterprise Infrastructure
USE_POSTGRES = _bool("USE_POSTGRES", False)
POSTGRES_URL = os.getenv("POSTGRES_URL", "postgresql://netguard:netguard_password@localhost:5432/netguard_db")




