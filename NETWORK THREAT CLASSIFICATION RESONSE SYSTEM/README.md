# NetGuard AI - Enhanced Threat Intelligence System

NetGuard AI is a multi-model network threat detection and response system. 

It demonstrates real-time intrusion detection using specialized ML models trained on the **CSE-CIC-IDS2018** real-world cybersecurity dataset. It can detect Normal Traffic, DDoS, Brute Force, SYN Floods, ICMP Floods, and Port Scans.

**Only ever run the included attack simulators against your own local lab (localhost) � never against a system you don't own or control.**

## Architecture

The system uses specialized Machine Learning models mapped to distinct traffic behaviors. A routing layer (detection_engine.py) selects the correct model for incoming live traffic, verifying it against a baseline Normal model to prevent false positives.

`	ext
                       NETGUARD AI
                            |
              +-------------+-------------+
              |                           |
        SHOPNEST WEBSITE             LIVE NETWORK
              |                           |
       +------+-------+                   |
       |              |                   |
      Logs         Requests               |
       |              |                   |
       v              v                   v
 Brute Force      HTTP DDoS          Packet Sensor
    Model            Model                |
                                          |
                          +---------------+---------------+
                          |               |               |
                          v               v               v
                     SYN Flood       ICMP Flood       Port Scan
                       Model            Model             Model
                          |               |               |
                          +---------------+---------------+
                                          |
                                          v
                                 Normal/Baseline Model
                                          |
                                          v
                                 Detection Engine
                                          |
                                          v
                                 Confidence Score
                                          |
                                          v
                                 Severity Engine
                                          |
                              +-----------+-----------+
                              |                       |
                              v                       v
                         Alert Engine             Response Engine
                              |                       |
                    +---------+---------+             v
                    |         |         |        IP Blocking
                    v         v         v
                  Email     Slack     Console
`

## Running the System

### Step 1: Environment Setup
Create a Python environment and install the required dependencies:
\\\ash
pip install -r requirements.txt
\\\

### Step 2: Configure Environment
Copy .env.example to .env and fill out your email/Slack parameters if needed.

### Step 3: Prepare the Dataset
Download the **CSE-CIC-IDS2018** dataset and place the CSV files into:
\\\
datasets/CSE-CIC-IDS2018/
\\\
*(See \datasets/README.md\ for more details.)*

### Step 4: Train the Models
Train all 6 specialized ML models:
\\\ ash
python -m ml.train_all
\\\

### Quick Start (Windows)
To instantly launch all backend services, sensors, and both React frontends in separate windows, simply run:
```bash
.\start_all.bat
```
*(If you use this method, you can skip directly to Step 8).*

### Step 5: Start the Backend Services (Manual)
Start the ShopNest API and the NetGuard Core API:
\\\ ash
python -m webapp.app
python -m api.app
\\\

### Step 6: Start the Sensors
Start the log sensor (for ShopNest app-level attacks) and packet sensor (requires Admin/Root privileges):
\\\ash
python -m sensors.log_sensor
python -m sensors.packet_sensor
\\\

### Step 7: Start the React Frontends
In two separate terminals:
\\\ash
# ShopNest e-commerce site
cd shop
npm install
npm run dev

# NetGuard Console / Dashboard
cd frontend
npm install
npm run dev
\\\

### Step 8: Use the System
1. Open the NetGuard Dashboard (usually \http://localhost:5173\).
2. Navigate to the **Attacker Control Panel**.
3. Launch a safe local attack simulation (e.g., SYN Flood, ICMP Flood, Port Scan, DDoS, Brute Force).
4. Watch the traffic get extracted, classified by the specialized models, and mitigated in real-time.


