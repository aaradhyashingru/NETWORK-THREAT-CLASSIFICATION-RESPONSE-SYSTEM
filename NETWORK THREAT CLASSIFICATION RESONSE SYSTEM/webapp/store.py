"""Isolated e-commerce data store for the NetGuard victim site.

Lives in its own webapp/store.db, completely separate from netguard.db
(which only holds NetGuard's own events/alerts/blocks).
"""
import sqlite3
from contextlib import contextmanager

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
"""

SEED_USERS = [
    ("admin", "admin123"),
]

SEED_PRODUCTS = [
    ("Wireless Bluetooth Headphones", "Electronics", 2499.00,
     "https://placehold.co/300x200?text=Headphones",
     "Over-ear wireless headphones with noise cancellation and 30hr battery life."),
    ("Smartphone 128GB", "Electronics", 18999.00,
     "https://placehold.co/300x200?text=Smartphone",
     "6.5-inch display, 128GB storage, dual camera smartphone."),
    ("Smartwatch Series 5", "Electronics", 3499.00,
     "https://placehold.co/300x200?text=Smartwatch",
     "Fitness tracking, heart-rate monitor, and notifications on your wrist."),
    ("Laptop Backpack", "Accessories", 899.00,
     "https://placehold.co/300x200?text=Backpack",
     "Water-resistant backpack with padded laptop compartment, fits up to 15.6 inch."),
    ("Running Shoes", "Fashion", 1799.00,
     "https://placehold.co/300x200?text=Running+Shoes",
     "Lightweight breathable running shoes with cushioned sole."),
    ("Denim Jacket", "Fashion", 1299.00,
     "https://placehold.co/300x200?text=Denim+Jacket",
     "Classic blue denim jacket, unisex fit, available in multiple sizes."),
    ("Cotton T-Shirt Pack of 3", "Fashion", 699.00,
     "https://placehold.co/300x200?text=T-Shirts",
     "Pack of 3 premium cotton t-shirts in assorted colors."),
    ("Non-Stick Cookware Set", "Home & Kitchen", 2199.00,
     "https://placehold.co/300x200?text=Cookware+Set",
     "5-piece non-stick cookware set, induction compatible."),
    ("LED Desk Lamp", "Home & Kitchen", 599.00,
     "https://placehold.co/300x200?text=Desk+Lamp",
     "Adjustable brightness LED desk lamp with USB charging port."),
    ("Yoga Mat", "Sports & Fitness", 799.00,
     "https://placehold.co/300x200?text=Yoga+Mat",
     "Non-slip 6mm thick yoga mat with carry strap."),
    ("Adjustable Dumbbell Set", "Sports & Fitness", 3999.00,
     "https://placehold.co/300x200?text=Dumbbells",
     "Adjustable dumbbell pair, 2-20kg range, space-saving design."),
    ("Novel: The Silent Ocean", "Books", 399.00,
     "https://placehold.co/300x200?text=Book",
     "A gripping mystery novel set on a remote research vessel."),
    ("Wireless Mouse", "Electronics", 599.00,
     "https://placehold.co/300x200?text=Wireless+Mouse",
     "Ergonomic wireless mouse with silent clicks and 1600 DPI."),
    ("Ceramic Coffee Mug Set", "Home & Kitchen", 449.00,
     "https://placehold.co/300x200?text=Coffee+Mugs",
     "Set of 4 ceramic coffee mugs, microwave and dishwasher safe."),
]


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
        if not conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            conn.executemany(
                "INSERT INTO users (username, password) VALUES (?, ?)", SEED_USERS
            )
        if not conn.execute("SELECT 1 FROM products LIMIT 1").fetchone():
            conn.executemany(
                "INSERT INTO products (name, category, price, image_url, description) "
                "VALUES (?, ?, ?, ?, ?)",
                SEED_PRODUCTS,
            )


def find_user(username, password):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ? AND password = ?",
            (username, password),
        ).fetchone()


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
