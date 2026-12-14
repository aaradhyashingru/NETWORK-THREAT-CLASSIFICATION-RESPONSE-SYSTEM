"""Isolated e-commerce data store for the NetGuard victim site.

Lives in its own webapp/store.db, completely separate from netguard.db
(which only holds NetGuard's own events/alerts/blocks).
"""
import sqlite3
import time
from contextlib import contextmanager

from werkzeug.security import check_password_hash, generate_password_hash

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'customer',
    email TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    price REAL NOT NULL,
    image_url TEXT NOT NULL,
    description TEXT NOT NULL,
    stock INTEGER NOT NULL DEFAULT 25
);

CREATE TABLE IF NOT EXISTS wishlists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    UNIQUE(user_id, product_id)
);

CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    owner_key TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT 'Guest',
    total REAL NOT NULL,
    item_count INTEGER NOT NULL DEFAULT 0,
    shipping_name TEXT NOT NULL DEFAULT '',
    shipping_address TEXT NOT NULL DEFAULT '',
    payment_method TEXT NOT NULL DEFAULT 'Card',
    status TEXT NOT NULL DEFAULT 'Placed',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    product_name TEXT NOT NULL,
    price REAL NOT NULL,
    quantity INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    user_id INTEGER,
    username TEXT NOT NULL,
    rating INTEGER NOT NULL,
    comment TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""

SEED_USERS = [
    ("admin", "admin123", "admin", "admin@shopnest.local"),
    ("sara", "sara123", "customer", "sara@shopnest.local"),
]

SEED_PRODUCTS = [
    ("Wireless Bluetooth Headphones", "Electronics", 2499.00,
     "/products/headphones.svg",
     "Over-ear wireless headphones with active noise cancellation and 30hr battery life.", 18),
    ("Smartphone 128GB", "Electronics", 18999.00,
     "/products/smartphone.svg",
     "6.5-inch AMOLED display, 128GB storage, dual-lens camera smartphone.", 12),
    ("Smartwatch Series 5", "Electronics", 3499.00,
     "/products/smartwatch.svg",
     "Fitness tracking, heart-rate monitor, and instant notifications on your wrist.", 22),
    ("Laptop Backpack", "Accessories", 899.00,
     "/products/backpack.svg",
     "Water-resistant backpack with padded laptop compartment, fits up to 15.6 inch.", 30),
    ("Running Shoes", "Fashion", 1799.00,
     "/products/running-shoes.svg",
     "Lightweight breathable running shoes with responsive cushioned sole.", 20),
    ("Denim Jacket", "Fashion", 1299.00,
     "/products/denim-jacket.svg",
     "Classic indigo denim jacket, unisex fit, available in multiple sizes.", 15),
    ("Cotton T-Shirt Pack of 3", "Fashion", 699.00,
     "/products/tshirts.svg",
     "Pack of 3 combed cotton t-shirts in versatile everyday colors.", 40),
    ("Non-Stick Cookware Set", "Home & Kitchen", 2199.00,
     "/products/cookware.svg",
     "5-piece non-stick cookware set with tempered glass lids, induction compatible.", 14),
    ("LED Desk Lamp", "Home & Kitchen", 599.00,
     "/products/desk-lamp.svg",
     "Adjustable brightness LED desk lamp with built-in USB charging port.", 28),
    ("Yoga Mat", "Sports & Fitness", 799.00,
     "/products/yoga-mat.svg",
     "Non-slip 6mm high-density yoga mat with carry strap.", 35),
    ("Adjustable Dumbbell Set", "Sports & Fitness", 3999.00,
     "/products/dumbbells.svg",
     "Adjustable dumbbell pair, 2-20kg range with space-saving locking plates.", 10),
    ("Novel: The Silent Ocean", "Books", 399.00,
     "/products/novel.svg",
     "A gripping mystery novel set aboard a remote deep-sea research vessel.", 45),
    ("Wireless Mouse", "Electronics", 599.00,
     "/products/wireless-mouse.svg",
     "Ergonomic wireless mouse with silent switches and 1600 DPI optical sensor.", 32),
    ("Ceramic Coffee Mug Set", "Home & Kitchen", 449.00,
     "/products/coffee-mugs.svg",
     "Set of 4 glazed ceramic coffee mugs, microwave and dishwasher safe.", 26),
]

PLACEHOLDER_IMAGE_MAP = {
    "Wireless Bluetooth Headphones": "/products/headphones.svg",
    "Smartphone 128GB": "/products/smartphone.svg",
    "Smartwatch Series 5": "/products/smartwatch.svg",
    "Laptop Backpack": "/products/backpack.svg",
    "Running Shoes": "/products/running-shoes.svg",
    "Denim Jacket": "/products/denim-jacket.svg",
    "Cotton T-Shirt Pack of 3": "/products/tshirts.svg",
    "Non-Stick Cookware Set": "/products/cookware.svg",
    "LED Desk Lamp": "/products/desk-lamp.svg",
    "Yoga Mat": "/products/yoga-mat.svg",
    "Adjustable Dumbbell Set": "/products/dumbbells.svg",
    "Novel: The Silent Ocean": "/products/novel.svg",
    "Wireless Mouse": "/products/wireless-mouse.svg",
    "Ceramic Coffee Mug Set": "/products/coffee-mugs.svg",
}

SEED_REVIEWS = [
    (1, "sara", 5, "Crystal clear audio and very comfortable ear cushions even on long calls."),
    (1, "admin", 4, "Solid battery life and fast USB-C charging."),
    (2, "sara", 5, "Display is bright and crisp, camera performs great in low light."),
    (3, "sara", 4, "Tracks workouts accurately and lasts nearly a week on one charge."),
    (4, "admin", 5, "Fits my 15-inch laptop snugly with plenty of room for chargers."),
    (12, "sara", 5, "Could not put it down -- great pacing from start to finish."),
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


def _ensure_column(conn, table, column, definition):
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_store():
    now = time.time()
    with get_conn() as conn:
        conn.executescript(SCHEMA)

        # Migrate pre-upgrade store.db tables cleanly
        _ensure_column(conn, "users", "role", "TEXT NOT NULL DEFAULT 'customer'")
        _ensure_column(conn, "users", "email", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "users", "created_at", "REAL NOT NULL DEFAULT 0")
        _ensure_column(conn, "products", "stock", "INTEGER NOT NULL DEFAULT 25")
        _ensure_column(conn, "reviews", "user_id", "INTEGER")
        _ensure_column(conn, "orders", "user_id", "INTEGER")
        _ensure_column(conn, "orders", "owner_key", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "orders", "item_count", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "orders", "shipping_name", "TEXT NOT NULL DEFAULT ''")

        for u, p, r, e in SEED_USERS:
            exists = conn.execute("SELECT 1 FROM users WHERE username = ?", (u,)).fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO users (username, password, role, email, created_at) VALUES (?, ?, ?, ?, ?)",
                    (u, generate_password_hash(p), r, e, now),
                )
        conn.execute("UPDATE users SET role = 'admin' WHERE username = 'admin'")

        # Upgrade any legacy plaintext passwords in store.db to salted hashes
        for urow in conn.execute("SELECT id, password FROM users").fetchall():
            pw = urow["password"] or ""
            if not pw.startswith(("scrypt:", "pbkdf2:")):
                conn.execute(
                    "UPDATE users SET password = ? WHERE id = ?",
                    (generate_password_hash(pw), urow["id"]),
                )

        if not conn.execute("SELECT 1 FROM products LIMIT 1").fetchone():
            conn.executemany(
                "INSERT INTO products (name, category, price, image_url, description, stock) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                SEED_PRODUCTS,
            )
        else:
            for name, svg_path in PLACEHOLDER_IMAGE_MAP.items():
                conn.execute(
                    "UPDATE products SET image_url = ? WHERE name = ? AND image_url LIKE 'https://placehold.co/%'",
                    (svg_path, name),
                )

        if not conn.execute("SELECT 1 FROM reviews LIMIT 1").fetchone():
            for idx, (pid, uname, rating, comment) in enumerate(SEED_REVIEWS):
                conn.execute(
                    "INSERT INTO reviews (product_id, user_id, username, rating, comment, created_at) "
                    "VALUES (?, NULL, ?, ?, ?, ?)",
                    (pid, uname, rating, comment, now - (len(SEED_REVIEWS) - idx) * 3600),
                )


# ---------- users & auth ----------

def find_user(username, password):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if not row:
            return None
        stored = row["password"] or ""
        if stored.startswith(("scrypt:", "pbkdf2:")):
            return row if check_password_hash(stored, password) else None
        if stored == password:
            conn.execute(
                "UPDATE users SET password = ? WHERE id = ?",
                (generate_password_hash(password), row["id"]),
            )
            return row
        return None


def get_user_by_username(username):
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()


def create_user(username, password, email="", role="customer"):
    hashed = generate_password_hash(password)
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, password, role, email, created_at) VALUES (?, ?, ?, ?, ?)",
            (username, hashed, role, email, time.time()),
        )
        return cur.lastrowid


def list_users(search_query=""):
    with get_conn() as conn:
        if search_query:
            like = f"%{search_query}%"
            return conn.execute(
                "SELECT id, username, role, email, created_at FROM users "
                "WHERE username LIKE ? OR email LIKE ? OR role LIKE ? ORDER BY id DESC",
                (like, like, like),
            ).fetchall()
        return conn.execute(
            "SELECT id, username, role, email, created_at FROM users ORDER BY id DESC"
        ).fetchall()


# ---------- products ----------

def _attach_ratings(conn, rows):
    stats = {
        r["product_id"]: (round(r["avg_rating"], 1), r["review_count"])
        for r in conn.execute(
            "SELECT product_id, AVG(rating) AS avg_rating, COUNT(*) AS review_count "
            "FROM reviews GROUP BY product_id"
        ).fetchall()
    }
    enriched = []
    for row in rows:
        item = dict(row)
        avg, cnt = stats.get(item["id"], (0.0, 0))
        item["avg_rating"] = avg
        item["review_count"] = cnt
        enriched.append(item)
    return enriched


def all_products():
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM products ORDER BY id").fetchall()
        return _attach_ratings(conn, rows)


def search_products(q):
    like = f"%{q}%"
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM products WHERE name LIKE ? OR category LIKE ? OR description LIKE ?",
            (like, like, like),
        ).fetchall()
        return _attach_ratings(conn, rows)


def get_product(product_id):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM products WHERE id = ?", (product_id,)
        ).fetchone()
        if not row:
            return None
        return _attach_ratings(conn, [row])[0]


def get_products_by_ids(ids):
    if not ids:
        return []
    placeholders = ",".join("?" * len(ids))
    with get_conn() as conn:
        return conn.execute(
            f"SELECT * FROM products WHERE id IN ({placeholders})", ids
        ).fetchall()


def create_product(name, category, price, image_url, description, stock=25):
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO products (name, category, price, image_url, description, stock) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (name, category, float(price), image_url, description, int(stock)),
        )
        return cur.lastrowid


def delete_product(product_id):
    with get_conn() as conn:
        conn.execute("DELETE FROM wishlists WHERE product_id = ?", (product_id,))
        conn.execute("DELETE FROM reviews WHERE product_id = ?", (product_id,))
        cur = conn.execute("DELETE FROM products WHERE id = ?", (product_id,))
        return cur.rowcount > 0


# ---------- wishlists ----------

def get_wishlist_products(user_id):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT p.* FROM products p "
            "JOIN wishlists w ON w.product_id = p.id "
            "WHERE w.user_id = ? ORDER BY w.created_at DESC",
            (user_id,),
        ).fetchall()
        return _attach_ratings(conn, rows)


def get_wishlist_product_ids(user_id):
    with get_conn() as conn:
        return [
            r["product_id"]
            for r in conn.execute(
                "SELECT product_id FROM wishlists WHERE user_id = ?", (user_id,)
            ).fetchall()
        ]


def toggle_wishlist(user_id, product_id):
    with get_conn() as conn:
        existing = conn.execute(
            "SELECT id FROM wishlists WHERE user_id = ? AND product_id = ?",
            (user_id, product_id),
        ).fetchone()
        if existing:
            conn.execute("DELETE FROM wishlists WHERE id = ?", (existing["id"],))
            return False
        conn.execute(
            "INSERT INTO wishlists (user_id, product_id, created_at) VALUES (?, ?, ?)",
            (user_id, product_id, time.time()),
        )
        return True


# ---------- reviews ----------

def get_reviews_for_product(product_id):
    with get_conn() as conn:
        return [
            dict(r)
            for r in conn.execute(
                "SELECT id, product_id, user_id, username, rating, comment, created_at "
                "FROM reviews WHERE product_id = ? ORDER BY created_at DESC",
                (product_id,),
            ).fetchall()
        ]


def add_review(product_id, user_id, username, rating, comment):
    rating_val = max(1, min(5, int(rating)))
    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO reviews (product_id, user_id, username, rating, comment, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (product_id, user_id, username, rating_val, comment, time.time()),
        )
        return cur.lastrowid


# ---------- orders ----------

def create_order(user_id, username, cart_counts, shipping_address="", payment_method="Card"):
    if not cart_counts:
        return None
    product_ids = list(cart_counts.keys())
    products = {p["id"]: dict(p) for p in get_products_by_ids(product_ids)}
    line_items = []
    total = 0.0
    for pid, qty in cart_counts.items():
        prod = products.get(pid)
        if not prod or qty <= 0:
            continue
        subtotal = prod["price"] * qty
        total += subtotal
        line_items.append((pid, prod["name"], prod["price"], qty))

    if not line_items:
        return None

    item_count = sum(qty for _, _, _, qty in line_items)
    owner_key = f"user:{username}" if user_id is not None else "guest"

    with get_conn() as conn:
        cur = conn.execute(
            "INSERT INTO orders (user_id, owner_key, username, total, item_count, shipping_name, "
            "shipping_address, payment_method, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Placed', ?)",
            (user_id, owner_key, username, total, item_count, username, shipping_address, payment_method, time.time()),
        )
        order_id = cur.lastrowid
        for pid, pname, price, qty in line_items:
            conn.execute(
                "INSERT INTO order_items (order_id, product_id, product_name, price, quantity) "
                "VALUES (?, ?, ?, ?, ?)",
                (order_id, pid, pname, price, qty),
            )
            conn.execute(
                "UPDATE products SET stock = MAX(0, stock - ?) WHERE id = ?",
                (qty, pid),
            )
        return order_id


def _hydrate_orders(conn, order_rows):
    orders = []
    for row in order_rows:
        o = dict(row)
        items = conn.execute(
            "SELECT product_id, product_name, price, quantity FROM order_items WHERE order_id = ?",
            (o["id"],),
        ).fetchall()
        o["items"] = [dict(it) for it in items]
        orders.append(o)
    return orders


def list_orders_for_user(user_id=None, username=None, guest_order_ids=None):
    with get_conn() as conn:
        if user_id is not None:
            rows = conn.execute(
                "SELECT * FROM orders WHERE user_id = ? OR username = ? ORDER BY created_at DESC",
                (user_id, username or ""),
            ).fetchall()
            return _hydrate_orders(conn, rows)
        if guest_order_ids:
            placeholders = ",".join("?" * len(guest_order_ids))
            rows = conn.execute(
                f"SELECT * FROM orders WHERE id IN ({placeholders}) ORDER BY created_at DESC",
                list(guest_order_ids),
            ).fetchall()
            return _hydrate_orders(conn, rows)
        return []


def list_all_orders():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM orders ORDER BY created_at DESC"
        ).fetchall()
        return _hydrate_orders(conn, rows)


def update_order_status(order_id, status):
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE orders SET status = ? WHERE id = ?",
            (status, order_id),
        )
        return cur.rowcount > 0


def admin_overview_stats():
    with get_conn() as conn:
        products_count = conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]
        low_stock_count = conn.execute("SELECT COUNT(*) FROM products WHERE stock <= 12").fetchone()[0]
        users_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        orders_count = conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0]
        revenue = conn.execute("SELECT COALESCE(SUM(total), 0) FROM orders").fetchone()[0]
        reviews_count = conn.execute("SELECT COUNT(*) FROM reviews").fetchone()[0]
        return {
            "products_count": products_count,
            "low_stock_count": low_stock_count,
            "users_count": users_count,
            "orders_count": orders_count,
            "revenue": round(float(revenue), 2),
            "reviews_count": reviews_count,
        }
