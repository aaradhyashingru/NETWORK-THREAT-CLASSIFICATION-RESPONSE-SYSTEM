"""Isolated data store for the NetGuard victim web application (VaultBank).

Lives in its own webapp/store.db, completely separate from netguard.db
(which only holds NetGuard's own events/alerts/blocks). Preserves legacy
products/cart helpers alongside VaultBank's accounts, transfers, and
transaction ledger so every NetGuard simulator continues to work smoothly.
"""
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    password TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    price REAL NOT NULL,
    image_url TEXT NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bank_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_username TEXT NOT NULL,
    account_number TEXT NOT NULL UNIQUE,
    account_name TEXT NOT NULL,
    account_type TEXT NOT NULL,
    routing_number TEXT NOT NULL,
    balance REAL NOT NULL,
    apy REAL NOT NULL DEFAULT 0.0,
    card_last4 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Active'
);

CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_username TEXT NOT NULL,
    tx_ref TEXT NOT NULL UNIQUE,
    account_id INTEGER NOT NULL,
    account_number TEXT NOT NULL,
    merchant_or_party TEXT NOT NULL,
    category TEXT NOT NULL,
    tx_type TEXT NOT NULL,
    amount REAL NOT NULL,
    status TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

SEED_USERS = [
    ("admin", "admin123"),
    ("alex.mercer", "vault2026"),
]

SEED_PRODUCTS = [
    ("Vault Checking Pro", "Core Banking", 0.00,
     "https://placehold.co/300x200?text=Checking+Pro",
     "Zero-fee institutional checking with instant domestic wires and virtual cards."),
    ("Treasury High-Yield Vault", "Treasury", 0.00,
     "https://placehold.co/300x200?text=Treasury+Vault",
     "4.85% APY automated liquidity sweep backed by short-term T-Bills."),
    ("Multi-Currency FX Desk", "Global Payments", 0.00,
     "https://placehold.co/300x200?text=FX+Desk",
     "Real-time interbank spreads across 28 currencies with automated hedging."),
    ("Hardware-Key Custody", "Security", 0.00,
     "https://placehold.co/300x200?text=Hardware+Custody",
     "FIDO2 + multi-sig approval policies for high-value corporate transfers."),
]


def _seed_banking_for_user(conn, username):
    existing = conn.execute(
        "SELECT 1 FROM bank_accounts WHERE owner_username = ? LIMIT 1",
        (username,),
    ).fetchone()
    if existing:
        return

    suffix = "10" if username == "admin" else "20"
    accounts = [
        (username, f"VB-4829-{suffix}94", "Primary Operating Checking", "Checking",
         "021000021", 48250.75, 0.45, "4419", "Active"),
        (username, f"VB-8831-{suffix}20", "High-Yield Reserve Vault", "High-Yield Savings",
         "021000021", 142800.00, 4.85, "8802", "Active"),
        (username, f"VB-9902-{suffix}18", "Treasury Liquidity Pool", "Treasury Vault",
         "021000021", 65000.00, 5.10, "3190", "Active"),
    ]
    conn.executemany(
        """INSERT INTO bank_accounts
           (owner_username, account_number, account_name, account_type,
            routing_number, balance, apy, card_last4, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        accounts,
    )

    acc_rows = conn.execute(
        "SELECT id, account_number FROM bank_accounts WHERE owner_username = ? ORDER BY id",
        (username,),
    ).fetchall()
    chk_id, chk_num = acc_rows[0]["id"], acc_rows[0]["account_number"]
    sav_id, sav_num = acc_rows[1]["id"], acc_rows[1]["account_number"]
    trs_id, trs_num = acc_rows[2]["id"], acc_rows[2]["account_number"]

    now = datetime.now()
    def _dt(days_ago, hour=14, minute=20):
        return (now - timedelta(days=days_ago)).replace(hour=hour, minute=minute, second=0).strftime("%Y-%m-%d %H:%M")

    tx_prefix = "ADM" if username == "admin" else "USR"
    transactions = [
        (username, f"TXN-{tx_prefix}-9041", chk_id, chk_num, "Stripe Settlement Payout",
         "Incoming Settlement", "credit", 18450.00, "Completed", "Weekly merchant batch settlement", _dt(0, 9, 15)),
        (username, f"TXN-{tx_prefix}-9040", chk_id, chk_num, "AWS Cloud Infrastructure",
         "Cloud Infra", "debit", 2340.50, "Completed", "Production VPC & compute billing", _dt(1, 16, 42)),
        (username, f"TXN-{tx_prefix}-9039", sav_id, sav_num, "US Treasury Yield Credit",
         "Interest Yield", "credit", 578.25, "Completed", "Monthly 4.85% APY interest payout", _dt(2, 8, 0)),
        (username, f"TXN-{tx_prefix}-9038", chk_id, chk_num, "Cloudflare Enterprise WAF",
         "Cybersecurity", "debit", 1250.00, "Completed", "Zero-trust edge firewall subscription", _dt(3, 11, 10)),
        (username, f"TXN-{tx_prefix}-9037", chk_id, chk_num, "Gusto Automated Payroll",
         "Payroll", "debit", 12800.00, "Completed", "Bi-weekly engineering payroll run", _dt(5, 10, 5)),
        (username, f"TXN-{tx_prefix}-9036", trs_id, trs_num, "Apex Institutional Wire",
         "Wire Transfer", "credit", 25000.00, "Completed", "Q4 treasury reserve allocation", _dt(6, 15, 30)),
        (username, f"TXN-{tx_prefix}-9035", chk_id, chk_num, "Global FX Desk - EUR/USD",
         "FX Settlement", "debit", 3120.00, "Pending", "Cross-border vendor invoice #4491", _dt(7, 13, 48)),
        (username, f"TXN-{tx_prefix}-9034", chk_id, chk_num, "Datadog Observability",
         "Cloud Infra", "debit", 640.00, "Completed", "APM & SIEM log ingestion", _dt(9, 17, 22)),
        (username, f"TXN-{tx_prefix}-9033", chk_id, chk_num, "Mercury Corporate Card",
         "Card Payment", "debit", 489.20, "Completed", "Travel & conference expenses", _dt(11, 12, 14)),
        (username, f"TXN-{tx_prefix}-9032", sav_id, sav_num, "Internal Liquidity Sweep",
         "Internal Transfer", "credit", 10000.00, "Completed", "Automated excess cash sweep", _dt(14, 9, 0)),
    ]
    conn.executemany(
        """INSERT INTO transactions
           (owner_username, tx_ref, account_id, account_number, merchant_or_party,
            category, tx_type, amount, status, note, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        transactions,
    )


@contextmanager
def get_conn():
    conn = sqlite3.connect(config.STORE_DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_store():
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        for uname, pwd in SEED_USERS:
            if not conn.execute("SELECT 1 FROM users WHERE username = ? LIMIT 1", (uname,)).fetchone():
                conn.execute("INSERT INTO users (username, password) VALUES (?, ?)", (uname, pwd))
        if not conn.execute("SELECT 1 FROM products LIMIT 1").fetchone():
            conn.executemany(
                "INSERT INTO products (name, category, price, image_url, description) "
                "VALUES (?, ?, ?, ?, ?)",
                SEED_PRODUCTS,
            )
        for uname, _ in SEED_USERS:
            _seed_banking_for_user(conn, uname)


def find_user(username, password):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ? AND password = ?",
            (username, password),
        ).fetchone()


def get_accounts(username):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM bank_accounts WHERE owner_username = ? ORDER BY id",
            (username,),
        ).fetchall()


def get_transactions(username, limit=50):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM transactions WHERE owner_username = ? ORDER BY created_at DESC, id DESC LIMIT ?",
            (username, limit),
        ).fetchall()


def search_transactions(username, q):
    like = f"%{q}%"
    with get_conn() as conn:
        return conn.execute(
            """SELECT * FROM transactions
               WHERE owner_username = ?
                 AND (tx_ref LIKE ? OR merchant_or_party LIKE ? OR category LIKE ?
                      OR note LIKE ? OR account_number LIKE ? OR status LIKE ?)
               ORDER BY created_at DESC, id DESC""",
            (username, like, like, like, like, like, like),
        ).fetchall()


def transfer_funds(username, from_account_id, recipient, amount, note="", category="Wire Transfer"):
    recipient = (recipient or "").strip()
    note = (note or "").strip() or "Outgoing VaultBank transfer"
    category = (category or "").strip() or "Wire Transfer"

    if not recipient:
        return False, "Recipient name or account is required."
    try:
        amount = round(float(amount), 2)
    except (TypeError, ValueError):
        return False, "Invalid transfer amount."
    if amount <= 0:
        return False, "Transfer amount must be greater than zero."

    with get_conn() as conn:
        acc = conn.execute(
            "SELECT * FROM bank_accounts WHERE id = ? AND owner_username = ?",
            (from_account_id, username),
        ).fetchone()
        if not acc:
            return False, "Source account not found."
        if acc["balance"] < amount:
            return False, f"Insufficient balance in {acc['account_name']}."

        conn.execute(
            "UPDATE bank_accounts SET balance = ROUND(balance - ?, 2) WHERE id = ?",
            (amount, from_account_id),
        )
        tx_ref = f"TXN-VB-{int(time.time() * 1000) % 1000000}"
        created_at = datetime.now().strftime("%Y-%m-%d %H:%M")
        cur = conn.execute(
            """INSERT INTO transactions
               (owner_username, tx_ref, account_id, account_number, merchant_or_party,
                category, tx_type, amount, status, note, created_at)
               VALUES (?, ?, ?, ?, ?, ?, 'debit', ?, 'Completed', ?, ?)""",
            (username, tx_ref, acc["id"], acc["account_number"], recipient,
             category, amount, note, created_at),
        )
        tx = conn.execute("SELECT * FROM transactions WHERE id = ?", (cur.lastrowid,)).fetchone()
        return True, dict(tx)


def search_products(q):
    like = f"%{q}%"
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM products WHERE name LIKE ? OR category LIKE ? OR description LIKE ?",
            (like, like, like),
        ).fetchall()


def all_products():
    with get_conn() as conn:
        return conn.execute("SELECT * FROM products ORDER BY id").fetchall()


def get_product(product_id):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM products WHERE id = ?", (product_id,)
        ).fetchone()


def get_products_by_ids(ids):
    if not ids:
        return []
    placeholders = ",".join("?" * len(ids))
    with get_conn() as conn:
        return conn.execute(
            f"SELECT * FROM products WHERE id IN ({placeholders})", ids
        ).fetchall()
