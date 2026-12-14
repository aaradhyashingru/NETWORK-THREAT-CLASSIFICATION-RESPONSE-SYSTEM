# NetGuard AI - Threat Classification & Automated Response System

NetGuard AI is a multi-model network and application intrusion detection and automated response system paired with **ShopNest**, a full-featured local e-commerce lab storefront.

**Only ever run the included attack simulators against your own local lab (`127.0.0.1`) — never against a system you don't own or control.**

## Architecture

- **ShopNest Storefront (`shop/` + `webapp/`):** Full storefront with product catalog & illustrations, signup/login (salted password hashes), wishlist, cart, order history, product reviews, and an `/admin` dashboard. Logs sanitized HTTP requests to `logs/access.log` (passwords redacted) and enforces active blocks at both the TCP socket (`BlockingRequestHandler`) and Flask `before_request` layers.
- **Log Sensor (`sensors/log_sensor.py`):** Tails `logs/access.log` and evaluates:
  - **Brute Force (`ml/login_behavior_model.joblib`):** Gradient-boosted classifier over per-IP login windows (`/api/login` and `/api/admin/login`).
  - **Temporal Sequence (`ml/sequence_model.joblib`):** Neural `MLPClassifier` catching low-and-slow stealth brute force and burst floods.
  - **HTTP Flood DDoS (`ml/http_flood_model.joblib`):** Gradient-boosted classifier over 10s request rate windows.
  - **SQL Injection (`ml/sqli_model.joblib`):** Hybrid character n-gram `TF-IDF` + lexical stats ensemble monitoring login, admin login, registration, product search, user search, and product reviews.
- **Packet Sensor (`sensors/packet_sensor.py` + `core/detection_engine.py`):** Sniffs live traffic with Scapy and classifies `NORMAL`, `DDOS`, `SYN_FLOOD`, `ICMP_FLOOD`, `PORT_SCAN`, `BRUTE_FORCE` (unified multiclass `HistGradientBoostingClassifier` + specialized fallbacks), plus zero-day `UNKNOWN_ANOMALY` detection via **`IsolationForest` + Neural Autoencoder (`MLPRegressor`)**.
- **Risk, Response, MITRE & Live Console (`core/`, `api/`, `frontend/`):** Scores risk (`risk_engine.py`), maps to MITRE ATT&CK (`incident_manager.py`), auto-blocks `HIGH`/`CRITICAL` threats with automatic OS firewall rule expiry cleanup (`response_engine.py`), and streams live alerts via Socket.IO + polling to the React console (`frontend/`).

## Running the System

### Step 1: Environment Setup
```bash
pip install -r requirements.txt
```

### Step 2: Configure Environment
Copy `.env.example` to `.env` and fill in optional SMTP, Slack, `NETGUARD_API_KEY`, or `ALLOWLIST_IPS` settings.

### Step 3: Prepare Dataset & Train All Models
Drop authentic **CSE-CIC-IDS2018**, **CIC-IDS2017**, or **CIC-DDoS2019** CSVs into `datasets/CSE-CIC-IDS2018/` (or train on custom CSVs via `--csv`), then run:
```bash
python -m ml.train_all
```

### Quick Start (Windows)
```bash
python run.py
```
*(Or `.\start_all.bat`. Pass `--no-wireshark` or `--no-browser` to skip optional windows. Press `Ctrl+C` in `run.py` to stop all spawned services.)*

### Manual Startup
```bash
python -m webapp.app
python -m api.app
python -m sensors.log_sensor
python -m sensors.packet_sensor
python -m core.reporter
```

In two separate terminals for the React frontends:
```bash
# ShopNest storefront (http://localhost:5174)
cd shop && npm install && npm run dev

# NetGuard Security Console (http://localhost:5173)
cd frontend && npm install && npm run dev
```

### Running Tests
```bash
python -m unittest -v tests/test_detection.py tests/test_pipeline.py
```
