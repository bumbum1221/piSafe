# PiSafe — IoT Network Security Gateway

A comprehensive IoT network security platform combining active vulnerability scanning, passive traffic monitoring with ML-based intrusion detection, ARP spoofing for MITM traffic capture, automated device blocking, and detailed reporting. Designed to run on a Raspberry Pi or similar Linux device.

---

## Features

### Active Scanning
- **Nmap-based network scanning** with four intensity levels — Stealth, Balanced, Aggressive, and Insane
- **Deep scan** with SSH credential testing (7 common pairs) and HTTP service probing
- **CVE lookup** via the NIST NVD API v2.0 with local caching
- **Risk scoring** based on CVSS scores, open port count, and scan intensity

### Passive Monitoring
- **ARP spoofing** (MITM) for transparent traffic interception using Scapy
- **Live packet capture** with queue-based architecture (capture thread → processing thread)
- **Bidirectional flow building** with TCP state tracking and idle timeouts
- **74-feature extraction** per flow (packet stats, byte counts, inter-arrival times, TCP flags, ratios, active/idle periods)

### ML-Based Intrusion Detection
- **Hybrid ensemble** approach:
  - Supervised Random Forest (200 trees) trained on the UNSW-NB15 dataset (175K+ labeled flows, 10 attack categories)
  - Unsupervised Isolation Forest for baseline anomaly detection
  - Rule-based fallback for DDoS, port scans, botnets, and data exfiltration
- **Conservative voting** — requires multi-source agreement to minimize false positives
- **Benign fast-path** — skips ML for low-rate traffic to well-known ports (53, 80, 443, etc.)
- Models persisted via joblib to `ml_models/`

### Automated Blocking
- `iptables`-based device blocking with whitelist support
- Auto-block on high-confidence ML detections
- Rate limiting (10 blocks/min) and configurable confidence threshold

### Randomized Capture Scheduling
- Anti-evasion scheduling with random time windows (8–30 s) and micro-gaps (50–500 ms)
- Three distribution strategies: uniform, exponential, triangular
- ≥95% duty cycle while eliminating predictable monitoring gaps

### Reporting & Export
- CSV and HTML export of all scan results (timestamped, saved to `reports/`)
- Bootstrap-styled HTML reports with color-coded risk levels

### Network Topology
- Interactive vis.js graph showing discovered devices and connections

### Real-Time Dashboard
- WebSocket-powered live updates (Socket.IO) for alerts, flows, and status
- Server-Sent Events for active scan progress

---

## Tech Stack

| Category | Technology |
|---|---|
| Backend | Flask, Flask-SocketIO, Flask-CORS |
| Real-time | WebSockets (Socket.IO), Server-Sent Events |
| Database | SQLite3 |
| Scanning | python-nmap |
| Packet Capture / ARP | Scapy |
| SSH Probing | Paramiko |
| ML | scikit-learn (RandomForest, IsolationForest), joblib |
| Data Processing | Pandas, NumPy |
| CVE Data | NIST NVD API v2.0 |
| Network Detection | netifaces |
| Blocking | iptables |
| Frontend | Jinja2 templates, Bootstrap 5, Chart.js, vis.js |

---

## Project Structure

```
pisafeV3/
├── main.py                  # Entry point — starts Flask-SocketIO on port 5000
├── app.py                   # Flask app with all routes, API endpoints, and WebSocket handlers
├── database.py              # SQLite schema (7 tables) and helper functions
├── network_utils.py         # Network/interface detection utilities
├── background_scanner.py    # Threaded scan runner with progress tracking
├── active_scan/
│   ├── scanner.py           # Nmap scanning engine (4 intensity levels)
│   ├── deep_scan.py         # SSH brute-force + HTTP service probing
│   ├── cve_lookup.py        # NIST NVD API client with file-based cache
│   └── risk_analyzer.py     # CVSS-based risk scoring
├── passive_monitoring/
│   ├── monitor_manager.py   # Central orchestrator for the passive pipeline
│   ├── arp_spoofer.py       # ARP spoofing (MITM) with auto-discovery
│   ├── packet_capture.py    # Scapy live capture with packet queue
│   ├── flow_builder.py      # Bidirectional flow grouping
│   ├── feature_extractor.py # 74-feature vector extraction per flow
│   ├── ml_detector.py       # Hybrid ML ensemble (RF + IF + rules)
│   ├── attack_dataset.py    # UNSW-NB15 dataset loader and mapper
│   ├── blocker.py           # iptables-based device blocking
│   └── scheduler.py         # Randomized capture window scheduler
├── reporting/
│   └── export_report.py     # CSV and HTML report generation
├── templates/               # Jinja2 HTML templates
│   ├── base.html            # Layout with nav (Home, Topology, Reports, Monitor)
│   ├── home.html            # Dashboard with scan form
│   ├── scan_status.html     # Real-time scan progress (SSE)
│   ├── scan_detail.html     # Per-device vulnerability details
│   ├── reports.html         # Scan results listing
│   ├── topology.html        # Network topology graph (vis.js)
│   └── passive_monitor.html # Passive monitoring dashboard
├── static/
│   └── style.css            # Custom styles
├── reports/                 # Generated CSV/HTML reports
├── ml_models/               # Saved ML model files (joblib)
├── datasets/                # Training datasets (UNSW-NB15)
└── pyproject.toml           # Python dependencies
```

---

## Prerequisites

- **Python 3.11+**
- **Nmap** installed and on PATH (`sudo apt install nmap`)
- **Root/sudo access** — required for ARP spoofing, packet capture, and iptables blocking
- **Linux** — uses `/proc/sys/net/ipv4/ip_forward` and iptables

---

## Setup

```bash
# Clone the repository
git clone <repo-url>
cd pisafeV3

# Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -e .
# or: pip install flask flask-socketio flask-cors python-nmap scapy paramiko scikit-learn pandas numpy netifaces joblib

# Set required environment variables
export SESSION_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

# Optional: NIST NVD API key for higher rate limits
export NIST_CVE_API_KEY="your-api-key-here"

# Or use a .env file
cat > .env << 'EOF'
SESSION_SECRET=<your-generated-secret>
NIST_CVE_API_KEY=<your-api-key>
EOF
export $(cat .env | xargs)
```

---

## Running

Passive monitoring and ARP spoofing require root privileges. Use `sudo -E` to preserve environment variables:

```bash
sudo -E venv/bin/python main.py
```

The app starts on **http://0.0.0.0:5000**.

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `SESSION_SECRET` | **Yes** | Flask session secret key. App will not start without it. |
| `NIST_CVE_API_KEY` | No | NVD API key for higher CVE lookup rate limits. |

---

## Database

SQLite file (`pisafe.db`) created automatically on startup. Tables:

| Table | Purpose |
|---|---|
| `devices` | Scanned devices (IP, MAC, hostname, OS, open ports, risk score) |
| `vulnerabilities` | CVEs linked to devices |
| `scan_progress` | Active scan job tracking |
| `flows` | Network flow records with ML classification |
| `alerts` | Attack and anomaly alerts |
| `blocked_devices` | Blocked device records |
| `baseline_profiles` | ML baseline profiles per device |
| `passive_monitor_status` | Passive monitor state |

> **Note:** The database is reset on each app startup (`fresh_start=True`).

---

## API Endpoints

All JSON API endpoints are available under `/api/`:

| Endpoint | Method | Description |
|---|---|---|
| `/api/home` | GET | Dashboard summary |
| `/api/devices` | GET | All devices with CVE counts |
| `/api/devices/<id>` | GET | Single device + vulnerabilities |
| `/api/scan` | POST | Start a scan |
| `/api/scan/<id>/progress` | GET | Scan progress |
| `/api/topology` | GET | Network topology graph data |
| `/api/network/interfaces` | GET | Available network interfaces |
| `/api/passive/status` | GET | Monitor status |
| `/api/passive/alerts` | GET | Recent alerts |
| `/api/passive/flows` | GET | Recent flows |
| `/api/passive/blocked` | GET | Blocked devices |
| `/api/passive/stats` | GET | Comprehensive passive stats |

---

## License

This project is developed as a university major project.
