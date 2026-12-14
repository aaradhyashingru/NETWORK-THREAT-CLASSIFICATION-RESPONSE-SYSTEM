import sqlite3
import time
from contextlib import contextmanager

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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

@contextmanager
def get_conn():
    conn = sqlite3.connect(config.DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def init_db():
    with get_conn() as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.executescript(SCHEMA)
        # Add new columns if missing
        try:
            conn.execute("ALTER TABLE events ADD COLUMN confidence REAL")
            conn.execute("ALTER TABLE events ADD COLUMN severity TEXT")
            conn.execute("ALTER TABLE events ADD COLUMN model_name TEXT")
            conn.execute("ALTER TABLE alerts ADD COLUMN confidence REAL")
            conn.execute("ALTER TABLE alerts ADD COLUMN severity TEXT")
            conn.execute("ALTER TABLE alerts ADD COLUMN model_name TEXT")
        except sqlite3.OperationalError:
            pass # Columns already exist

def insert_event(source, attack_type, src_ip, detail="", confidence=None, severity=None, model_name=None):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO events (ts, source, attack_type, src_ip, detail, confidence, severity, model_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (time.time(), source, attack_type, src_ip, detail, confidence, severity, model_name),
        )

def insert_alert(attack_type, src_ip, detail="", blocked=False, notified=False, source=None, confidence=None, severity=None, model_name=None):
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO alerts (ts, attack_type, source, src_ip, detail, blocked, notified, confidence, severity, model_name) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (time.time(), attack_type, source, src_ip, detail, int(blocked), int(notified), confidence, severity, model_name),
        )
        return cur.lastrowid

def recent_alert_exists(attack_type, src_ip, source=None, within_seconds=30):
    cutoff = time.time() - within_seconds
    with get_conn() as conn:
        row = conn.execute(
            "SELECT 1 FROM alerts WHERE attack_type=? AND src_ip=? AND source=? AND ts>=? LIMIT 1",
            (attack_type, src_ip, source, cutoff),
        ).fetchone()
        return row is not None

def block_ip(ip, reason, duration_seconds):
    now = time.time()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO blocked_ips (ip, reason, blocked_at, expires_at, active) "
            "VALUES (?, ?, ?, ?, 1) "
            "ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, blocked_at=excluded.blocked_at, "
            "expires_at=excluded.expires_at, active=1",
            (ip, reason, now, now + duration_seconds),
        )

def unblock_ip(ip):
    with get_conn() as conn:
        conn.execute("UPDATE blocked_ips SET active=0 WHERE ip=?", (ip,))

def unblock_all_ips():
    with get_conn() as conn:
        conn.execute("UPDATE blocked_ips SET active=0 WHERE active=1")

def is_ip_blocked(ip):
    now = time.time()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT 1 FROM blocked_ips WHERE ip=? AND active=1 AND expires_at>? LIMIT 1",
            (ip, now),
        ).fetchone()
        return row is not None

def expire_stale_blocks():
    now = time.time()
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT ip FROM blocked_ips WHERE active=1 AND expires_at<=?", (now,)
        ).fetchall()
        expired_ips = [r["ip"] for r in rows]
        if expired_ips:
            conn.execute(
                "UPDATE blocked_ips SET active=0 WHERE active=1 AND expires_at<=?", (now,)
            )
        return expired_ips

def list_active_blocks():
    expire_stale_blocks()
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM blocked_ips WHERE active=1 ORDER BY blocked_at DESC"
        )]

def list_recent_alerts(limit=100):
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", (limit,)
        )]

def alert_counts_by_type(since_ts=0):
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT attack_type, COUNT(*) as count FROM alerts WHERE ts>=? "
            "GROUP BY attack_type ORDER BY count DESC",
            (since_ts,),
        )]

def top_attacker_ips(since_ts=0, limit=10):
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT src_ip, COUNT(*) as count FROM alerts WHERE ts>=? AND src_ip IS NOT NULL "
            "GROUP BY src_ip ORDER BY count DESC LIMIT ?",
            (since_ts, limit),
        )]

def set_attack_override(attack_type, severity):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO attack_overrides (attack_type, severity, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(attack_type) DO UPDATE SET severity=excluded.severity, updated_at=excluded.updated_at",
            (attack_type.upper(), severity.upper(), time.time())
        )

def get_attack_override(attack_type):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT severity FROM attack_overrides WHERE attack_type=? AND updated_at > ?", 
            (attack_type.upper(), time.time() - 3600)
        ).fetchone()
        if row:
            return row["severity"]
        return None
