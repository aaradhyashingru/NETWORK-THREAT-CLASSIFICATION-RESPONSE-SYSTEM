"""VaultBank -- the NetGuard victim digital banking app, backend API.

Provides realistic banking endpoints (login, account balances, fund transfers,
transaction search, public bank status/services) while preserving ShopNest's
legacy /api/products* routes so every NetGuard sensor and attack simulator
works without modification.

Every request is logged to logs/access.log for the sensors, and blocked IPs
get dropped at the TCP layer (BlockingRequestHandler) or rejected with 403
via the before_request hook.

Run with:  python -m webapp.app
"""
import json
import time

from flask import Flask, request, jsonify, session
from werkzeug.serving import WSGIRequestHandler

import config
from core import db
from webapp import store

app = Flask(__name__)
app.secret_key = config.SECRET_KEY


class BlockingRequestHandler(WSGIRequestHandler):
    """Drops a blocked IP's connection immediately on accept, before any
    HTTP parsing or Flask routing happens -- so a blocked attacker never
    reaches the application layer at all, and can't cost the server any
    per-request work beyond a single blocklist lookup."""

    def handle(self):
        ip = self.client_address[0]
        if db.is_ip_blocked(ip):
            try:
                self.connection.close()
            except Exception:
                pass
            return
        super().handle()


def _row(r):
    return dict(r) if r is not None else None


def write_access_log(ip, method, path, params, status):
    entry = {
        "ts": time.time(),
        "ip": ip,
        "method": method,
        "path": path,
        "params": params,
        "status": status,
    }
    with open(config.ACCESS_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


@app.before_request
def block_and_log():
    ip = request.remote_addr
    if db.is_ip_blocked(ip):
        return jsonify({"error": "Forbidden: your IP has been blocked by NetGuard."}), 403


@app.after_request
def log_response(response):
    ip = request.remote_addr
    params = dict(request.values)
    write_access_log(ip, request.method, request.path, params, response.status_code)
    # CORS fallback for direct (non-proxied) access -- normal dev usage goes
    # through shop/vite.config.js's proxy and never needs this.
    origin = request.headers.get("Origin")
    if origin == config.SHOP_FRONTEND_ORIGIN:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


@app.route("/api/<path:_unused>", methods=["OPTIONS"])
def cors_preflight(_unused):
    return "", 204


@app.route("/api/overview")
def api_overview():
    user = session.get("user")
    services = [_row(p) for p in store.all_products()]
    if not user:
        return jsonify({
            "bank_name": "VaultBank",
            "authenticated": False,
            "services": services,
            "accounts": [],
            "total_balance": 0.0,
            "recent_transactions": [],
        })

    accounts = [_row(a) for a in store.get_accounts(user)]
    total_balance = round(sum(a["balance"] for a in accounts), 2)
    recent_transactions = [_row(t) for t in store.get_transactions(user, limit=6)]
    return jsonify({
        "bank_name": "VaultBank",
        "authenticated": True,
        "user": user,
        "services": services,
        "accounts": accounts,
        "total_balance": total_balance,
        "recent_transactions": recent_transactions,
    })


@app.route("/api/accounts")
def api_accounts():
    user = session.get("user")
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    accounts = [_row(a) for a in store.get_accounts(user)]
    total_balance = round(sum(a["balance"] for a in accounts), 2)
    return jsonify({"accounts": accounts, "total_balance": total_balance})


@app.route("/api/transactions")
def api_transactions():
    user = session.get("user")
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    limit = request.args.get("limit", 50, type=int)
    return jsonify([_row(t) for t in store.get_transactions(user, limit=limit)])


@app.route("/api/transactions/search")
def api_transactions_search():
    user = session.get("user")
    if not user:
        return jsonify({"error": "Authentication required."}), 401
    q = request.args.get("q", "")
    results = store.search_transactions(user, q) if q else store.get_transactions(user, limit=50)
    return jsonify([_row(t) for t in results])


@app.route("/api/transfers", methods=["POST"])
def api_transfers():
    user = session.get("user")
    if not user:
        return jsonify({"error": "Authentication required."}), 401

    payload = request.get_json(silent=True) or request.form
    try:
        from_account_id = int(payload.get("from_account_id", 0))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Invalid source account."}), 400

    recipient = payload.get("recipient", "")
    amount = payload.get("amount", 0)
    note = payload.get("note", "")
    category = payload.get("category", "Wire Transfer")

    ok, result = store.transfer_funds(user, from_account_id, recipient, amount, note=note, category=category)
    if not ok:
        return jsonify({"ok": False, "error": result}), 400

    accounts = [_row(a) for a in store.get_accounts(user)]
    total_balance = round(sum(a["balance"] for a in accounts), 2)
    return jsonify({
        "ok": True,
        "transaction": result,
        "accounts": accounts,
        "total_balance": total_balance,
    })


@app.route("/api/products")
def api_products():
    return jsonify([_row(p) for p in store.all_products()])


@app.route("/api/products/search")
def api_products_search():
    q = request.args.get("q", "")
    results = store.search_products(q) if q else store.all_products()
    return jsonify([_row(p) for p in results])


@app.route("/api/session")
def api_session():
    user = session.get("user")
    total_balance = 0.0
    if user:
        accounts = store.get_accounts(user)
        total_balance = round(sum(a["balance"] for a in accounts), 2)
    return jsonify({
        "user": user,
        "cart_count": len(session.get("cart", [])),
        "failed_attempts": session.get("failed_attempts", 0),
        "total_balance": total_balance,
    })


@app.route("/api/login", methods=["POST"])
def api_login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    row = store.find_user(username, password)
    if row:
        session["user"] = row["username"]
        session["failed_attempts"] = 0
        return jsonify({"ok": True, "user": row["username"]})

    session["failed_attempts"] = session.get("failed_attempts", 0) + 1
    return jsonify({
        "ok": False,
        "error": "Invalid username or password.",
        "failed_attempts": session["failed_attempts"],
    }), 401


@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.pop("user", None)
    session["failed_attempts"] = 0
    return jsonify({"ok": True})


@app.route("/api/cart")
def api_cart():
    ids = session.get("cart", [])
    items = [_row(p) for p in store.get_products_by_ids(ids)]
    total = sum(p["price"] for p in items)
    return jsonify({"items": items, "total": total})


@app.route("/api/cart/add/<int:product_id>", methods=["POST"])
def api_cart_add(product_id):
    cart_list = session.get("cart", [])
    cart_list.append(product_id)
    session["cart"] = cart_list
    return jsonify({"ok": True, "cart_count": len(cart_list)})


@app.route("/api/cart/checkout", methods=["POST"])
def api_checkout():
    session["cart"] = []
    return jsonify({"ok": True})


if __name__ == "__main__":
    db.init_db()
    store.init_store()
    app.run(host="127.0.0.1", port=config.WEBAPP_PORT, debug=False,
             threaded=True, request_handler=BlockingRequestHandler)
