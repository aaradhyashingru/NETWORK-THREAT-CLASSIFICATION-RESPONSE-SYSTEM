# NetGuard AI — Network Threat Classification & Automated Response System

**NetGuard AI** is an end-to-end network and application intrusion detection and automated response (IDS/IPS) platform paired with **ShopNest**, a local full-stack e-commerce lab storefront. It captures live HTTP access logs and raw network packets, classifies attacks using an ensemble of supervised and unsupervised machine learning models, scores incident risk, maps detections to MITRE ATT&CK techniques, streams live alerts to a React security console, and automatically blocks high-risk attackers at both the application and OS firewall layers.

> **Important Safety Notice:** Only run the included attack simulators against your own local lab environment (`127.0.0.1`). Never run traffic floods, scans, brute-force scripts, or SQL injection payloads against systems you do not own or have explicit permission to test.

---

## Table of Contents

- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Machine Learning Models & Metrics](#machine-learning-models--metrics)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Project Structure](#project-structure)
- [Tech Stack](#tech-stack)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [1. Clone & Set Up Python Environment](#1-clone--set-up-python-environment)
  - [2. Install Frontend Dependencies](#2-install-frontend-dependencies)
  - [3. Configure Environment Variables](#3-configure-environment-variables)
  - [4. Prepare Datasets & Train Models](#4-prepare-datasets--train-models)
- [Running the System](#running-the-system)
  - [One-Command Startup (Recommended on Windows)](#one-command-startup-recommended-on-windows)
  - [Manual Startup](#manual-startup)
  - [Service URLs & Ports](#service-urls--ports)
- [Testing & Attack Simulators](#testing--attack-simulators)
- [API Reference](#api-reference)
- [Security Hardening Built In](#security-hardening-built-in)
- [Troubleshooting](#troubleshooting)
- [Notes on Ignored Files](#notes-on-ignored-files)

---

## Key Features

### Multi-Layer Threat Detection
- **Log-Based Application Inspection (`sensors/log_sensor.py`):** Tails `logs/access.log` in real time to detect:
  - **Brute Force Attacks** on `/api/login` and `/api/admin/login` using per-IP sliding window features.
  - **Low-and-Slow Stealth Attacks** using a temporal sequence neural classifier (`MLPClassifier`).
  - **HTTP Flood DDoS** using 10-second per-IP request rate windows.
  - **SQL Injection (SQLi)** using a hybrid character n-gram `TF-IDF` + lexical statistics ensemble monitoring login, admin login, registration, product search, user search, and product review endpoints.
- **Packet-Level Network Inspection (`sensors/packet_sensor.py`):** Sniffs live network traffic via Scapy in 5-second flow windows and classifies `NORMAL`, `DDOS`, `SYN_FLOOD`, `ICMP_FLOOD`, `PORT_SCAN`, and `BRUTE_FORCE` using a unified multiclass `HistGradientBoostingClassifier` backed by specialized binary classifiers.
- **Zero-Day Anomaly Detection:** Combines an unsupervised **`IsolationForest`** and a **Neural Autoencoder (`MLPRegressor` 16–6–16)** trained on normal baseline traffic to flag unknown traffic patterns as `UNKNOWN_ANOMALY`.

### Automated Response & Incident Management
- **Dynamic Risk Scoring (`core/risk_engine.py`):** Computes explicit risk scores and severities (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) from model confidence and live behavioral/flow features.
- **MITRE ATT&CK Enrichment (`core/incident_manager.py`):** Automatically tags every alert with its corresponding MITRE ATT&CK technique ID and name.
- **Dual-Layer Blocking (`core/response_engine.py` & `webapp/app.py`):**
  - **Application/Socket Layer:** Rejects blocked IPs immediately on TCP accept (`BlockingRequestHandler`) and Flask `before_request`, backed by a 1-second thread-safe in-memory blocklist cache.
  - **OS Firewall Layer:** Optionally applies Windows Firewall rules (`netsh advfirewall`) for high-severity threats and automatically removes expired rules after `BLOCK_DURATION_SECONDS` (default `600s`).
  - **Self-Lockout Protection:** Maintains an `ALLOWLIST_IPS` list (including auto-detected host LAN IP) so critical addresses are never auto-blocked.
- **Live Alerting & Reporting:** Deduplicates alerts (30s window), streams events via Socket.IO + REST polling, supports optional SMTP email & Slack webhook alerts, and generates scheduled incident reports via `core/reporter.py`.

### Live Security Console & Lab Storefront
- **NetGuard Console (`frontend/`):** React + Vite dashboard showing real-time alerts, MITRE mappings, active blocks with one-click unblock, model evaluation metadata, attack visualization charts, live Wireshark capture launcher, and an integrated Attacker Panel for controlled lab testing.
- **ShopNest Storefront (`shop/` + `webapp/`):** Realistic e-commerce application with product catalog, search, signup/login, wishlist, shopping cart, checkout, order history, product reviews, and an `/admin` management dashboard.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Lab["Lab Target (ShopNest)"]
        SHOP["React Storefront\nlocalhost:5174"] --> WEB["Flask Backend\n127.0.0.1:5000"]
        WEB --> LOGS[("logs/access.log\n(passwords redacted)")]
    end

    subgraph Sensors["Detection Sensors"]
        LOGS --> LS["Log Sensor\n(Brute Force, HTTP Flood,\nSQLi, Sequence MLP)"]
        NET["Live Network Traffic\n(Scapy / Npcap)"] --> PS["Packet Sensor\n(5s Flow Windows)"]
    end

    subgraph Engine["Classification & Response Core"]
        PS --> DE["Detection Engine\n(Multiclass + Binary +\nIForest & Autoencoder)"]
        LS --> AE["Alert & Risk Engine\n(MITRE Mapping + Dedupe)"]
        DE --> AE
        AE --> DB[("SQLite (WAL)\n/ Optional Postgres")]
        AE --> RE["Response Engine\n(Firewall Rules + Expiry)"]
        AE --> NOTIFY["Email / Slack\nNotifications"]
    end

    subgraph Console["SOC Console"]
        DB --> API["NetGuard Core API\n127.0.0.1:5050\n(REST + Socket.IO)"]
        RE --> API
        API --> UI["React Console\nlocalhost:5173"]
    end
```

---

## Machine Learning Models & Metrics

All models are trained via `python -m ml.train_all` and evaluated metadata is saved to `ml/models/model_metadata.json` (displayed in the NetGuard Console).

| Model / Task | Algorithm | Dataset | Accuracy | Precision | Recall | F1 Score |
| --- | --- | --- | :---: | :---: | :---: | :---: |
| **Multiclass Network Traffic** | `HistGradientBoostingClassifier` | CIC-IDS2017 + CIC-DDoS2019 | 97.26% | 97.42% | 97.26% | 97.27% |
| **Normal vs Attack** | Random Forest | CIC-IDS2017 + CIC-DDoS2019 | 97.57% | 97.58% | 97.57% | 97.57% |
| **DDoS (Packet Flow)** | `HistGradientBoostingClassifier` | CIC-IDS2017 + CIC-DDoS2019 | 99.30% | 99.32% | 99.30% | 99.31% |
| **Brute Force (Packet Flow)** | Random Forest | CIC-IDS2017 + CIC-DDoS2019 | 98.40% | 98.43% | 98.40% | 98.41% |
| **SYN Flood** | `HistGradientBoostingClassifier` | CIC-IDS2017 + CIC-DDoS2019 | 100.00% | 100.00% | 100.00% | 100.00% |
| **ICMP Flood** | `HistGradientBoostingClassifier` | CIC-IDS2017 + CIC-DDoS2019 | 100.00% | 100.00% | 100.00% | 100.00% |
| **Port Scan** | Random Forest | CIC-IDS2017 + CIC-DDoS2019 | 100.00% | 100.00% | 100.00% | 100.00% |
| **Zero-Day Anomaly (IForest)** | Isolation Forest (Unsupervised) | Normal baseline | 65.36% | 94.38% | 32.67% | 48.54% |
| **Zero-Day Anomaly (AE)** | Neural Autoencoder (`MLPRegressor` 16–6–16) | Normal baseline | 60.18% | 95.52% | 21.35% | 34.90% |
| **Login Brute Force (Log)** | `HistGradientBoostingClassifier` | `login_sessions_combined.csv` | 100.00% | 100.00% | 100.00% | 100.00% |
| **HTTP Flood (Log)** | `HistGradientBoostingClassifier` | Synthetic HTTP Sessions | 100.00% | 100.00% | 100.00% | 100.00% |
| **SQL Injection (Log)** | Char-TFIDF + Lexical Stats (LR + RF) | `sqli_combined.csv` | 99.54% | 99.55% | 99.54% | 99.54% |
| **Temporal Sequence** | Neural Classifier (`MLP` 32–16) | Synthetic Temporal Sequences | 99.86% | 99.86% | 99.86% | 99.86% |

> **Note:** High precision / lower recall on the unsupervised anomaly detectors (`IsolationForest` and `Autoencoder`) is expected — they are tuned conservatively to minimize false alarms on normal traffic while serving as a fallback for unseen attacks that supervised models do not recognize. Synthetic-data scores (`http_flood`, `temporal_sequence`) and curated window scores reflect lab/benchmark separation rather than guaranteed production rates.

---

## MITRE ATT&CK Mapping

| Detected Threat Type | MITRE ATT&CK Technique |
| --- | --- |
| `BRUTE_FORCE` | `T1110` — Brute Force |
| `DDOS` | `T1498` — Network Denial of Service |
| `SYN_FLOOD` | `T1498.001` — Direct Network Flood |
| `ICMP_FLOOD` | `T1498.001` — Direct Network Flood |
| `PORT_SCAN` | `T1046` — Network Service Discovery |
| `SQL_INJECTION` | `T1190` — Exploit Public-Facing Application |
| `UNKNOWN_ANOMALY` | `T1071` — Anomalous / Zero-Day Activity |

---

## Project Structure

```text
.
├── run.py / run.bat / run.ps1          # Root one-command launchers (delegates to app folder)
├── start_all.bat / start_all.ps1       # Convenience batch/PowerShell startup wrappers
├── .gitignore                          # Excludes .env, raw datasets, DBs, logs, pcaps, reports
└── NETWORK THREAT CLASSIFICATION RESONSE SYSTEM/
    ├── config.py                       # Central configuration loaded from .env
    ├── requirements.txt                # Python dependencies
    ├── .env.example                    # Template for environment variables
    ├── api/                            # NetGuard Core API (Flask REST + Socket.IO on :5050)
    ├── webapp/                         # ShopNest Flask backend (:5000) & SQLite store
    ├── frontend/                       # NetGuard React/Vite security console (:5173)
    ├── shop/                           # ShopNest React/Vite storefront (:5174)
    ├── sensors/
    │   ├── log_sensor.py               # Real-time access.log analyzer
    │   └── packet_sensor.py            # Live Scapy packet flow analyzer
    ├── core/
    │   ├── detection_engine.py         # Multiclass, binary & zero-day ML inference
    │   ├── risk_engine.py              # Risk score & severity calculation
    │   ├── alert_engine.py             # Deduplication, alerting & response dispatch
    │   ├── response_engine.py          # Block/unblock & Windows Firewall rule lifecycle
    │   ├── incident_manager.py         # MITRE ATT&CK technique mapping
    │   ├── explainability.py           # Feature contribution explanations
    │   ├── reporter.py                 # Scheduled markdown incident reports
    │   ├── notifier.py                 # Optional SMTP email & Slack webhook alerts
    │   ├── db.py / db_sqlite.py        # SQLite (WAL mode) storage layer
    │   └── db_postgres.py / redis_client.py / kafka_client.py
    ├── ml/                             # Feature extractors, trainers, evaluation & .joblib models
    ├── scripts/
    │   ├── prepare_real_datasets.py    # Builds balanced datasets from CIC/SQLi/Loghub CSVs
    │   └── generate_dataset.py         # Synthetic dataset generator helper
    ├── attack_simulators/              # Safe local lab simulators (brute force, floods, scan, SQLi)
    ├── workers/detection_worker.py     # Optional async queue worker
    └── tests/
        ├── test_detection.py           # ML pipeline, sequence, SQLi & anomaly tests
        └── test_pipeline.py            # Security, redaction, API auth, allowlist & expiry tests
```

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend & APIs** | Python 3, Flask, Flask-SocketIO, APScheduler, python-dotenv |
| **Frontends** | React 19, Vite 8, React Router 7, Socket.IO Client, Motion |
| **Machine Learning** | scikit-learn (`HistGradientBoostingClassifier`, `RandomForestClassifier`, `IsolationForest`, `MLPClassifier`, `MLPRegressor`, `TF-IDF`), NumPy, pandas, joblib |
| **Network Capture** | Scapy, Npcap (Windows), Wireshark (optional live capture) |
| **Storage** | SQLite (WAL mode by default), optional PostgreSQL & Redis |
| **Testing & Linting** | Python `unittest`, `pytest`, `oxlint` |

---

## Getting Started

### Prerequisites
- **Python 3.10+**
- **Node.js 18+** and `npm`
- **Npcap** (required on Windows for live loopback/network packet sniffing in `packet_sensor.py`)
- **Wireshark** (optional — enables live per-IP capture from the console)
- **Administrator terminal** (required only for live packet capture and Windows Firewall `netsh` rules)

### 1. Clone & Set Up Python Environment

```powershell
git clone https://github.com/aaradhyashingru/NETWORK-THREAT-CLASSIFICATION-RESPONSE-SYSTEM.git
cd NETWORK-THREAT-CLASSIFICATION-RESPONSE-SYSTEM
cd "NETWORK THREAT CLASSIFICATION RESONSE SYSTEM"

python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Install Frontend Dependencies

In `NETWORK THREAT CLASSIFICATION RESONSE SYSTEM/`:

```powershell
cd frontend
npm install
cd ..\shop
npm install
cd ..
```

### 3. Configure Environment Variables

Copy `.env.example` to `.env` inside `NETWORK THREAT CLASSIFICATION RESONSE SYSTEM/`:

```powershell
Copy-Item .env.example .env
```

Key configuration options:

| Variable | Default | Purpose |
| --- | --- | --- |
| `WEBAPP_PORT` | `5000` | ShopNest Flask backend port |
| `API_PORT` | `5050` | NetGuard Core API port |
| `SECRET_KEY` | Auto-generated | Flask session secret (set explicitly for persistence across restarts) |
| `NETGUARD_API_KEY` | *(empty)* | Optional shared key required via `X-API-Key` header on mutating API calls |
| `SHOP_FRONTEND_ORIGIN` | `http://localhost:5174` | Allowed origin for ShopNest |
| `CONSOLE_FRONTEND_ORIGIN` | `http://localhost:5173` | Allowed origin for NetGuard Console |
| `BLOCK_DURATION_SECONDS` | `600` | Auto-block lifetime before expiry & firewall rule cleanup |
| `ALLOWLIST_IPS` | *(auto LAN IP)* | Comma-separated IPs exempt from auto-blocking (e.g., `127.0.0.1` for safe browser testing) |
| `ENABLE_FIREWALL_BLOCK` | `false` in `.env.example` | Enable/disable OS-level Windows Firewall blocking (`netsh`) |
| `SNIFF_INTERFACE` | *(auto)* | Network interface name for Scapy / Wireshark capture |
| `WIRESHARK_PATH` | *(auto-detected)* | Custom path to `Wireshark.exe` |
| `SMTP_*` / `SLACK_WEBHOOK_URL` | *(empty)* | Optional email and Slack alert notifications |
| `USE_POSTGRES` / `REDIS_HOST` | `false` / `localhost` | Optional enterprise DB & deduplication backend |

### 4. Prepare Datasets & Train Models

Raw external datasets are excluded from Git because of their size. To rebuild datasets from downloaded **CIC-IDS2017**, **CIC-DDoS2019**, **Modified_SQL_Dataset.csv**, and **Loghub OpenSSH** logs:

1. Place the downloaded files under `datasets/CIC-IDS2017/`, `datasets/CIC-DDoS2019/`, `datasets/sqli/`, and `datasets/auth/`.
2. Run the dataset preparation script:
   ```powershell
   python -m scripts.prepare_real_datasets
   ```
3. Train the entire model suite (writes `.joblib` artifacts and `ml/models/model_metadata.json`):
   ```powershell
   python -m ml.train_all
   ```

*(Pre-trained `.joblib` models are included in the codebase folder so you can run the system right away without downloading multi-GB datasets first.)*

---

## Running the System

### One-Command Startup (Recommended on Windows)

From the **repository root** (or inside `NETWORK THREAT CLASSIFICATION RESONSE SYSTEM/`):

```powershell
python run.py
```

Or double-click / run `.\start_all.bat` or `.\run.ps1`.

Optional flags:
- `python run.py --no-wireshark` — skip launching Wireshark
- `python run.py --no-browser` — skip auto-opening browser tabs

Press `Ctrl+C` in the runner console to stop spawned processes.

### Manual Startup

Run each component from `NETWORK THREAT CLASSIFICATION RESONSE SYSTEM/`:

```powershell
# Terminal 1: ShopNest Backend
python -m webapp.app

# Terminal 2: NetGuard Core API
python -m api.app

# Terminal 3: Log Sensor (brute force, HTTP flood, SQLi, temporal sequence)
python -m sensors.log_sensor

# Terminal 4: Packet Sensor (needs Administrator + Npcap)
python -m sensors.packet_sensor

# Terminal 5: Scheduled Incident Reporter (optional)
python -m core.reporter

# Terminal 6: ShopNest Storefront
cd shop
npm run dev

# Terminal 7: NetGuard Security Console
cd frontend
npm run dev
```

### Service URLs & Ports

| Service | URL | Description |
| --- | --- | --- |
| **NetGuard Security Console** | `http://localhost:5173` | Live alerts, blocks, charts, model info & Attacker Panel |
| **ShopNest Storefront** | `http://localhost:5174` | E-commerce lab website (`/`, `/admin`, reviews, cart, orders) |
| **NetGuard Core API** | `http://127.0.0.1:5050` | REST + Socket.IO backend for console & response control |
| **ShopNest Backend API** | `http://127.0.0.1:5000` | Victim web app API generating sanitized `logs/access.log` |

---

## Testing & Attack Simulators

### Run Automated Tests

From `NETWORK THREAT CLASSIFICATION RESONSE SYSTEM/`:

```powershell
.\venv\Scripts\python.exe -m unittest -v tests/test_detection.py tests/test_pipeline.py
```

These tests cover:
- ML engine loading, port-scan classification, dynamic explainability, hybrid TF-IDF SQLi detection, temporal sequence stealth brute-force detection, and zero-day anomaly detection.
- Password hashing, access log redaction, API origin/API-key/IP validation, allowlist & expired block cleanup, MITRE mapping completeness, brute-force risk scoring, and stale-IP eviction.

### Safe Local Attack Simulators

You can trigger simulations from the **Attacker Panel** in the NetGuard Console (`http://localhost:5173`) or directly via CLI against `127.0.0.1`:

| Attack | Simulator Module | Target Layer |
| --- | --- | --- |
| **Brute Force** | `attack_simulators/brute_force.py` | ShopNest `/api/login` & `/api/admin/login` (Log Sensor) |
| **SQL Injection** | `attack_simulators/sql_injection.py` | Search, login, registration, reviews (Log Sensor) |
| **HTTP DDoS Flood** | `attack_simulators/ddos_flood.py` | High-rate HTTP requests (Log + Packet Sensors) |
| **SYN Flood** | `attack_simulators/syn_flood.py` | TCP SYN burst traffic (Packet Sensor) |
| **ICMP Flood** | `attack_simulators/icmp_flood.py` | ICMP echo flood traffic (Packet Sensor) |
| **Port Scan** | `attack_simulators/port_scan.py` | Multi-port sweep traffic (Packet Sensor) |

---

## API Reference

### NetGuard Core API (`http://127.0.0.1:5050`)

Mutating endpoints (`POST`) enforce `Origin` validation and accept `X-API-Key` when `NETGUARD_API_KEY` is configured.

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/alerts?limit=50` | Recent alerts enriched with `mitre_technique` |
| `GET` | `/api/blocks` | Active blocked IPs (cleans up expired rules first) |
| `GET` | `/api/summary` | 24-hour alert counts grouped by attack type |
| `GET` | `/api/models/metadata` | Trained model algorithms, datasets & evaluation metrics |
| `GET` | `/api/attack/config` | Default simulator configuration |
| `GET` | `/api/attack/status` | Running status of each attack simulator |
| `POST` | `/api/unblock/<ip>` | Unblock a validated IP and remove its firewall rule |
| `POST` | `/api/unblock_all` | Unblock all active IPs |
| `POST` | `/api/attack/<type>` | Launch simulator (`ddos`, `brute_force`, `syn_flood`, `icmp_flood`, `port_scan`, `sql_injection`) |
| `POST` | `/api/reports/generate` | Generate a markdown incident report in `reports/` |
| `POST` | `/api/wireshark/live/<ip>` | Open live Wireshark capture filtered to validated `<ip>` |

### ShopNest Backend API (`http://127.0.0.1:5000`)

- **Catalog & Reviews:** `GET /api/products`, `GET /api/products/search`, `GET /api/products/<id>`, `POST /api/products/<id>/reviews`
- **Auth & Session:** `GET /api/session`, `POST /api/register`, `POST /api/login`, `POST /api/logout`
- **Wishlist, Cart & Orders:** `/api/wishlist`, `/api/wishlist/toggle/<id>`, `/api/cart`, `/api/cart/add/<id>`, `/api/cart/update/<id>`, `/api/cart/remove/<id>`, `/api/cart/checkout`, `GET /api/orders`
- **Admin:** `POST /api/admin/login`, `GET /api/admin/overview`, `POST /api/admin/products`, `DELETE /api/admin/products/<id>`, `GET /api/admin/orders`, `POST /api/admin/orders/<id>/status`, `GET /api/admin/users`

---

## Security Hardening Built In

- **Credential Protection:** User passwords are stored using salted hashes in `webapp/store.db`, and sensitive fields (`password`, `confirm_password`, `passwd`, `pwd`) are replaced with `[REDACTED]` before writing to `logs/access.log`.
- **Strict API Guardrails:** No wildcard `*` CORS — only configured console origins are allowed, with Origin checks and optional `X-API-Key` authentication on mutating endpoints.
- **Input Validation:** IP parameters passed to `/api/unblock/<ip>` and `/api/wireshark/live/<ip>` are validated with `ipaddress.ip_address()` before use.
- **Log & Memory Bounds:** `logs/access.log` rotates at `ACCESS_LOG_MAX_BYTES` (default 10 MB), PCAP retention caps at `PCAP_MAX_FILES` (default 50), and stale IP trackers are periodically evicted in `log_sensor.py`.

---

## Troubleshooting

- **Packet Sensor captures no packets:** Install **Npcap** (with WinPcap API-compatible mode and loopback capture enabled), run the terminal as **Administrator**, and set `SNIFF_INTERFACE` in `.env` if auto-detection picks the wrong adapter.
- **Locked yourself out locally during testing:** Add `127.0.0.1` to `ALLOWLIST_IPS` in `.env`, or unblock via `POST http://127.0.0.1:5050/api/unblock/127.0.0.1` (or click **Unblock** in the console).
- **Wireshark button reports executable not found:** Set `WIRESHARK_PATH` in `.env` (for example `C:\Program Files\Wireshark\Wireshark.exe`).
- **Windows Firewall rules don't apply or remove:** Ensure `ENABLE_FIREWALL_BLOCK=true` in `.env` and run with Administrator privileges.
- **Frontend shows CORS or 401 errors:** Verify `CONSOLE_FRONTEND_ORIGIN` / `SHOP_FRONTEND_ORIGIN` match your browser URL, and send `X-API-Key` if `NETGUARD_API_KEY` is set.

---

## Notes on Ignored Files

Per `.gitignore`, local secrets and large runtime artifacts are intentionally kept out of version control:
- `.env` files
- Raw datasets (`datasets/**/*.csv`, `.log`, `.parquet`)
- SQLite databases (`*.db`)
- Logs and packet captures (`logs/`, `*.log`, `*.pcap`)
- Generated reports (`reports/report_*.md`)
- Virtual environments and build artifacts (`venv/`, `node_modules/`, `dist/`, `__pycache__/`)
