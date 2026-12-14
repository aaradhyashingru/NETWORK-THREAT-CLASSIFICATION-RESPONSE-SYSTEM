import psycopg2
from psycopg2.extras import RealDictCursor
import time
import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id SERIAL PRIMARY KEY,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    src_ip TEXT,
    detail TEXT,
    confidence REAL,
    severity TEXT,
    model_name TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
    ts REAL NOT NULL,
    attack_type TEXT NOT NULL,
    source TEXT,
    src_ip TEXT,
    detail TEXT,
    blocked INTEGER NOT NULL DEFAULT 0,
    notified INTEGER NOT NULL DEFAULT 0,
    confidence REAL,
    severity TEXT,
    model_name TEXT
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    ip TEXT PRIMARY KEY,
    reason TEXT,
    blocked_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS attack_overrides (
    attack_type TEXT PRIMARY KEY,
    severity TEXT,
    updated_at REAL
);
"""

def get_conn():
    conn = psycopg2.connect(config.POSTGRES_URL)
    conn.autocommit = True
    return conn

def init_db():
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(SCHEMA)

def insert_event(source, attack_type, src_ip, detail="", confidence=None, severity=None, model_name=None):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO events (ts, source, attack_type, src_ip, detail, confidence, severity, model_name) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                (time.time(), source, attack_type, src_ip, detail, confidence, severity, model_name),
            )

def insert_alert(attack_type, src_ip, detail="", blocked=False, notified=False, source=None, confidence=None, severity=None, model_name=None):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO alerts (ts, attack_type, source, src_ip, detail, blocked, notified, confidence, severity, model_name) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                (time.time(), attack_type, source, src_ip, detail, int(blocked), int(notified), confidence, severity, model_name),
            )
            return cur.fetchone()[0]

def recent_alert_exists(attack_type, src_ip, source=None, within_seconds=30):
    cutoff = time.time() - within_seconds
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM alerts WHERE attack_type=%s AND src_ip=%s AND source=%s AND ts>=%s LIMIT 1",
                (attack_type, src_ip, source, cutoff),
            )
            return cur.fetchone() is not None

def block_ip(ip, reason, duration_seconds):
    now = time.time()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO blocked_ips (ip, reason, blocked_at, expires_at, active) "
                "VALUES (%s, %s, %s, %s, 1) "
                "ON CONFLICT(ip) DO UPDATE SET reason=EXCLUDED.reason, blocked_at=EXCLUDED.blocked_at, "
                "expires_at=EXCLUDED.expires_at, active=1",
                (ip, reason, now, now + duration_seconds),
            )

def unblock_ip(ip):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE blocked_ips SET active=0 WHERE ip=%s", (ip,))

def unblock_all_ips():
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE blocked_ips SET active=0 WHERE active=1")

def is_ip_blocked(ip):
    now = time.time()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM blocked_ips WHERE ip=%s AND active=1 AND expires_at>%s LIMIT 1",
                (ip, now),
            )
            return cur.fetchone() is not None

def expire_stale_blocks():
    now = time.time()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT ip FROM blocked_ips WHERE active=1 AND expires_at<=%s", (now,)
            )
            expired_ips = [r[0] for r in cur.fetchall()]
            if expired_ips:
                cur.execute(
                    "UPDATE blocked_ips SET active=0 WHERE active=1 AND expires_at<=%s", (now,)
                )
            return expired_ips

def list_active_blocks():
    expire_stale_blocks()
    with get_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM blocked_ips WHERE active=1 ORDER BY blocked_at DESC")
            return cur.fetchall()

def list_recent_alerts(limit=100):
    with get_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM alerts ORDER BY ts DESC LIMIT %s", (limit,))
            return cur.fetchall()

def alert_counts_by_type(since_ts=0):
    with get_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT attack_type, COUNT(*) as count FROM alerts WHERE ts>=%s "
                "GROUP BY attack_type ORDER BY count DESC",
                (since_ts,),
            )
            return cur.fetchall()

def top_attacker_ips(since_ts=0, limit=10):
    with get_conn() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                "SELECT src_ip, COUNT(*) as count FROM alerts WHERE ts>=%s AND src_ip IS NOT NULL "
                "GROUP BY src_ip ORDER BY count DESC LIMIT %s",
                (since_ts, limit),
            )
            return cur.fetchall()

def set_attack_override(attack_type, severity):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO attack_overrides (attack_type, severity, updated_at) VALUES (%s, %s, %s) "
                "ON CONFLICT(attack_type) DO UPDATE SET severity=EXCLUDED.severity, updated_at=EXCLUDED.updated_at",
                (attack_type.upper(), severity.upper(), time.time())
            )

def get_attack_override(attack_type):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT severity FROM attack_overrides WHERE attack_type=%s AND updated_at > %s", 
                (attack_type.upper(), time.time() - 3600)
            )
            row = cur.fetchone()
            if row:
                return row[0]
            return None

