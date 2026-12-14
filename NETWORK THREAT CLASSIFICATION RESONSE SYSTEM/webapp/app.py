"""ShopNest -- the NetGuard victim e-commerce site, backend API.

Full-featured storefront backend (catalog, search, signup/login, wishlist,
cart, order history, product reviews, and /admin management endpoints) with
a deliberately brute-forceable login so the login-behavior ML engine has real
attack traffic to detect. Every request is logged to logs/access.log for the
sensors, and blocked IPs are rejected at both the TCP layer
(BlockingRequestHandler) and before_request hook.

Run with:  python -m webapp.app
"""
from collections import Counter
import json
import os
import threading
import time

from flask import Flask, request, jsonify, session
from werkzeug.serving import WSGIRequestHandler

import config
from core import db
from webapp import store

app = Flask(__name__)
app.secret_key = config.SECRET_KEY

VALID_ORDER_STATUSES = {"Placed", "Processing", "Shipped", "Delivered", "Cancelled"}
_SENSITIVE_PARAM_KEYS = {"password", "confirm_password", "passwd", "pwd"}
_LOG_ROTATE_LOCK = threading.Lock()


class _BlockCache:
    """Short-TTL (1s) thread-safe blocklist cache so TCP accept & before_request
    checks do not open a new SQLite connection for every flood packet."""

    def __init__(self, ttl_seconds=1.0):
        self.ttl = ttl_seconds
        self._lock = threading.Lock()
        self._expires = {}  # ip -> (blocked_bool, checked_at)

    def is_blocked(self, ip):
        now = time.time()
        with self._lock:
            entry = self._expires.get(ip)
            if entry and (now - entry[1]) < self.ttl:
                return entry[0]
        blocked = db.is_ip_blocked(ip)
        with self._lock:
            self._expires[ip] = (blocked, now)
            if len(self._expires) > 2048:
                cutoff = now - self.ttl
                self._expires = {k: v for k, v in self._expires.items() if v[1] >= cutoff}
        return blocked


_block_cache = _BlockCache(ttl_seconds=1.0)


class BlockingRequestHandler(WSGIRequestHandler):
    """Drops a blocked IP's connection immediately on accept, before any
    HTTP parsing or Flask routing happens."""

    def handle(self):
        ip = self.client_address[0]
        if _block_cache.is_blocked(ip):
            try:
                self.connection.close()
            except Exception:
                pass
            return
        super().handle()


def _row(r):
    return dict(r) if r is not None else None


def _current_user():
    username = session.get("user")
    if not username:
        return None
    return store.get_user_by_username(username)


def _param(name, default=""):
    if name in request.form:
        return request.form.get(name, default)
    body = request.get_json(silent=True)
    if isinstance(body, dict) and name in body:
        return body.get(name, default)
    return request.args.get(name, default)


def _redact_params(params):
    cleaned = {}
    for k, v in (params or {}).items():
        if str(k).lower() in _SENSITIVE_PARAM_KEYS:
            cleaned[k] = "[REDACTED]"
        else:
            cleaned[k] = v
    return cleaned


def _rotate_access_log_if_needed():
    path = config.ACCESS_LOG_PATH
    try:
        if path.exists() and path.stat().st_size >= config.ACCESS_LOG_MAX_BYTES:
            bak2 = path.with_name(f"{path.name}.2")
            bak1 = path.with_name(f"{path.name}.1")
            if bak2.exists():
                bak2.unlink()
            if bak1.exists():
                bak1.replace(bak2)
            path.replace(bak1)
    except OSError:
        pass


def write_access_log(ip, method, path, params, status):
    entry = {
        "ts": time.time(),
        "ip": ip,
        "method": method,
        "path": path,
        "params": _redact_params(params),
        "status": status,
    }
    with _LOG_ROTATE_LOCK:
        _rotate_access_log_if_needed()
        with open(config.ACCESS_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


@app.before_request
def block_and_log():
    ip = request.remote_addr
    if _block_cache.is_blocked(ip):
        return jsonify({"error": "Forbidden: your IP has been blocked by NetGuard."}), 403

    # Basic Origin-based CSRF protection for browser mutating requests
    if request.method in ("POST", "PUT", "DELETE"):
        origin = request.headers.get("Origin")
        if origin:
            allowed = {
                config.SHOP_FRONTEND_ORIGIN,
                f"http://127.0.0.1:{config.WEBAPP_PORT}",
                f"http://localhost:{config.WEBAPP_PORT}",
                "http://127.0.0.1:5174",
            }
            if origin not in allowed:
                return jsonify({"error": "Forbidden: untrusted cross-origin request."}), 403


@app.after_request
def log_response(response):
    ip = request.remote_addr
    params = dict(request.values)
    if request.is_json:
        body = request.get_json(silent=True)
        if isinstance(body, dict):
            params.update({k: v for k, v in body.items() if k not in params})
    write_access_log(ip, request.method, request.path, params, response.status_code)
    origin = request.headers.get("Origin")
    if origin == config.SHOP_FRONTEND_ORIGIN:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Methods"] = "GET,POST,DELETE,OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


@app.route("/api/<path:_unused>", methods=["OPTIONS"])
def cors_preflight(_unused):
    return "", 204


# ---------- catalog & reviews ----------

@app.route("/api/products")
def api_products():
    return jsonify(store.all_products())


@app.route("/api/products/search")
def api_products_search():
    q = request.args.get("q", "")
    results = store.search_products(q) if q else store.all_products()
    return jsonify(results)


@app.route("/api/products/<int:product_id>")
def api_product_detail(product_id):
    product = store.get_product(product_id)
    if not product:
        return jsonify({"error": "Product not found."}), 404
    reviews = store.get_reviews_for_product(product_id)
    return jsonify({"product": product, "reviews": reviews})


@app.route("/api/products/<int:product_id>/reviews", methods=["POST"])
def api_add_review(product_id):
    product = store.get_product(product_id)
    if not product:
        return jsonify({"error": "Product not found."}), 404

    user = _current_user()
    if not user:
        return jsonify({"error": "Please log in to post a review."}), 401

    comment = str(_param("comment", "")).strip()
    if not comment:
        return jsonify({"error": "Review comment cannot be empty."}), 400

    try:
        rating = int(_param("rating", 5))
    except (TypeError, ValueError):
        rating = 5

    review_id = store.add_review(product_id, user["id"], user["username"], rating, comment)
    return jsonify({"ok": True, "review_id": review_id}), 201


# ---------- session & authentication ----------

@app.route("/api/session")
def api_session():
    user = _current_user()
    if user:
        wishlist_ids = store.get_wishlist_product_ids(user["id"])
    else:
        wishlist_ids = session.get("wishlist", [])
    return jsonify({
        "user": user["username"] if user else None,
        "role": user["role"] if user else None,
        "cart_count": len(session.get("cart", [])),
        "wishlist_count": len(wishlist_ids),
        "wishlist_ids": wishlist_ids,
        "failed_attempts": session.get("failed_attempts", 0),
    })


@app.route("/api/register", methods=["POST"])
def api_register():
    username = str(_param("username", "")).strip()
    password = str(_param("password", ""))
    email = str(_param("email", "")).strip()

    if len(username) < 2 or len(password) < 4:
        return jsonify({"ok": False, "error": "Username (min 2 chars) and password (min 4 chars) are required."}), 400

    if store.get_user_by_username(username):
        return jsonify({"ok": False, "error": "Username already exists."}), 409

    store.create_user(username, password, email=email, role="customer")
    session["user"] = username
    session["role"] = "customer"
    session["failed_attempts"] = 0
    return jsonify({"ok": True, "user": username, "role": "customer"}), 201


@app.route("/api/login", methods=["POST"])
def api_login():
    username = str(_param("username", ""))
    password = str(_param("password", ""))
    row = store.find_user(username, password)
    if row:
        session["user"] = row["username"]
        session["role"] = row["role"]
        session["failed_attempts"] = 0
        return jsonify({"ok": True, "user": row["username"], "role": row["role"]})

    session["failed_attempts"] = session.get("failed_attempts", 0) + 1
    return jsonify({
        "ok": False,
        "error": "Invalid username or password.",
        "failed_attempts": session["failed_attempts"],
    }), 401


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.pop("user", None)
    session.pop("role", None)
    session["failed_attempts"] = 0
    return jsonify({"ok": True})


# ---------- wishlist ----------

@app.route("/api/wishlist")
def api_wishlist():
    user = _current_user()
    if user:
        items = store.get_wishlist_products(user["id"])
    else:
        ids = session.get("wishlist", [])
        all_map = {p["id"]: p for p in store.all_products()}
        items = [all_map[pid] for pid in ids if pid in all_map]
    return jsonify({"items": items})


@app.route("/api/wishlist/toggle/<int:product_id>", methods=["POST"])
def api_wishlist_toggle(product_id):
    if not store.get_product(product_id):
        return jsonify({"error": "Product not found."}), 404

    user = _current_user()
    if user:
        wishlisted = store.toggle_wishlist(user["id"], product_id)
        wishlist_ids = store.get_wishlist_product_ids(user["id"])
    else:
        wl = list(session.get("wishlist", []))
        if product_id in wl:
            wl.remove(product_id)
            wishlisted = False
        else:
            wl.append(product_id)
            wishlisted = True
        session["wishlist"] = wl
        wishlist_ids = wl

    return jsonify({
        "ok": True,
        "wishlisted": wishlisted,
        "wishlist_count": len(wishlist_ids),
        "wishlist_ids": wishlist_ids,
    })


# ---------- cart & orders ----------

@app.route("/api/cart")
def api_cart():
    ids = session.get("cart", [])
    counts = Counter(ids)
    products = {p["id"]: _row(p) for p in store.get_products_by_ids(list(counts.keys()))}
    items = []
    line_items = []
    total = 0.0

    for pid in ids:
        if pid in products:
            items.append(products[pid])

    for pid, qty in counts.items():
        prod = products.get(pid)
        if not prod:
            continue
        subtotal = prod["price"] * qty
        total += subtotal
        line_items.append({**prod, "quantity": qty, "subtotal": subtotal})

    return jsonify({"items": items, "line_items": line_items, "total": total})


@app.route("/api/cart/add/<int:product_id>", methods=["POST"])
def api_cart_add(product_id):
    cart_list = session.get("cart", [])
    cart_list.append(product_id)
    session["cart"] = cart_list
    return jsonify({"ok": True, "cart_count": len(cart_list)})


@app.route("/api/cart/update/<int:product_id>", methods=["POST"])
def api_cart_update(product_id):
    try:
        qty = int(_param("quantity", 1))
    except (TypeError, ValueError):
        qty = 1
    cart_list = [pid for pid in session.get("cart", []) if pid != product_id]
    if qty > 0:
        cart_list.extend([product_id] * min(qty, 99))
    session["cart"] = cart_list
    return jsonify({"ok": True, "cart_count": len(cart_list)})


@app.route("/api/cart/remove/<int:product_id>", methods=["POST"])
def api_cart_remove(product_id):
    cart_list = [pid for pid in session.get("cart", []) if pid != product_id]
    session["cart"] = cart_list
    return jsonify({"ok": True, "cart_count": len(cart_list)})


@app.route("/api/cart/checkout", methods=["POST"])
def api_checkout():
    ids = session.get("cart", [])
    counts = dict(Counter(ids))
    user = _current_user()
    shipping_address = str(_param("shipping_address", "Default Delivery Address")).strip()
    payment_method = str(_param("payment_method", "Credit / Debit Card")).strip()

    order_id = None
    if counts:
        order_id = store.create_order(
            user["id"] if user else None,
            user["username"] if user else "Guest",
            counts,
            shipping_address=shipping_address or "Default Delivery Address",
            payment_method=payment_method or "Credit / Debit Card",
        )
        if order_id and not user:
            guest_ids = list(session.get("guest_order_ids", []))
            guest_ids.append(order_id)
            session["guest_order_ids"] = guest_ids

    session["cart"] = []
    return jsonify({"ok": True, "order_id": order_id})


@app.route("/api/orders")
def api_orders():
    user = _current_user()
    if user:
        orders = store.list_orders_for_user(user_id=user["id"], username=user["username"])
    else:
        orders = store.list_orders_for_user(guest_order_ids=session.get("guest_order_ids", []))
    return jsonify({"orders": orders})


# ---------- admin portal ----------

def _require_admin():
    user = _current_user()
    if not user:
        return None, (jsonify({"error": "Admin authentication required."}), 401)
    if user["role"] != "admin":
        return None, (jsonify({"error": "Forbidden: admin privileges required."}), 403)
    return user, None


@app.route("/api/admin/login", methods=["POST"])
def api_admin_login():
    username = str(_param("username", ""))
    password = str(_param("password", ""))
    row = store.find_user(username, password)
    if row and row["role"] == "admin":
        session["user"] = row["username"]
        session["role"] = row["role"]
        session["failed_attempts"] = 0
        return jsonify({"ok": True, "user": row["username"], "role": row["role"]})

    session["failed_attempts"] = session.get("failed_attempts", 0) + 1
    status = 403 if row else 401
    msg = "Account does not have admin privileges." if row else "Invalid admin credentials."
    return jsonify({
        "ok": False,
        "error": msg,
        "failed_attempts": session["failed_attempts"],
    }), status


@app.route("/api/admin/overview")
def api_admin_overview():
    _, err = _require_admin()
    if err:
        return err
    return jsonify({
        "stats": store.admin_overview_stats(),
        "recent_orders": store.list_all_orders()[:10],
    })


@app.route("/api/admin/products", methods=["POST"])
def api_admin_add_product():
    _, err = _require_admin()
    if err:
        return err
    name = str(_param("name", "")).strip()
    category = str(_param("category", "Electronics")).strip()
    description = str(_param("description", "")).strip()
    image_url = str(_param("image_url", "/products/headphones.svg")).strip() or "/products/headphones.svg"
    try:
        price = float(_param("price", 0))
        stock = int(_param("stock", 25))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid price or stock."}), 400

    if not name or price <= 0:
        return jsonify({"error": "Product name and positive price are required."}), 400

    pid = store.create_product(name, category, price, image_url, description, stock)
    return jsonify({"ok": True, "id": pid}), 201


@app.route("/api/admin/products/<int:product_id>", methods=["DELETE"])
def api_admin_delete_product(product_id):
    _, err = _require_admin()
    if err:
        return err
    deleted = store.delete_product(product_id)
    if not deleted:
        return jsonify({"error": "Product not found."}), 404
    return jsonify({"ok": True})


@app.route("/api/admin/orders")
def api_admin_orders():
    _, err = _require_admin()
    if err:
        return err
    return jsonify({"orders": store.list_all_orders()})


@app.route("/api/admin/orders/<int:order_id>/status", methods=["POST"])
def api_admin_order_status(order_id):
    _, err = _require_admin()
    if err:
        return err
    status = str(_param("status", "")).strip()
    if status not in VALID_ORDER_STATUSES:
        return jsonify({"error": "Invalid order status."}), 400
    updated = store.update_order_status(order_id, status)
    if not updated:
        return jsonify({"error": "Order not found."}), 404
    return jsonify({"ok": True, "status": status})


@app.route("/api/admin/users")
def api_admin_users():
    _, err = _require_admin()
    if err:
        return err
    q = request.args.get("q", "")
    return jsonify({"users": [_row(u) for u in store.list_users(q)]})


if __name__ == "__main__":
    db.init_db()
    store.init_store()
    app.run(host="127.0.0.1", port=config.WEBAPP_PORT, debug=False,
             threaded=True, request_handler=BlockingRequestHandler)
