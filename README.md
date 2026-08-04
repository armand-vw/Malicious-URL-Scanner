<h1 align="center">🔍 Malicious URL Scanner</h1>
<p align="center">
  <strong>Lightweight async web application for detecting phishing, malware, and suspicious URLs</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11+-blue?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/FastAPI-0.104+-teal?logo=fastapi" alt="FastAPI">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="License">
  <img src="https://img.shields.io/badge/async-100%25-9cf" alt="Async">
</p>

<p align="center">
  <i>No JS execution. No rendering engines. No client-side risk.<br>Just clean, async structural URL analysis you can trust.</i>
</p>

---

##  Table of Contents

- [Overview](#-overview)
- [Architecture](#-architecture)
- [Screenshots](#-screenshots)
- [Features](#-features)
- [Quick Start](#-quick-start)
- [API Reference](#-api-reference)
- [Scoring Engine](#-scoring-engine)
- [Detection Capabilities](#-detection-capabilities)
- [Security](#-security)
- [Project Structure](#-project-structure)
- [Configuration](#-configuration)
- [Contributing](#-contributing)
- [License](#-license)

---

##  Overview

Malicious URL Scanner inspects URLs for phishing indicators, malicious structural patterns, domain anomalies, and network redirects. It combines **static heuristics**, **async network reconnaissance**, and **optional threat intelligence APIs** into a single unified risk score (0–100).

Built for security researchers, SOC analysts, and anyone who wants to know if a link is safe — before clicking it.

---

##  Architecture

```
                    ┌─────────────────┐
                    │   Web Browser    │
                    │  (dark UI in     │
                    │   FastAPI/Jinja2)│
                    └────────┬─────────┘
                             │ POST /api/scan
                    ┌────────▼─────────┐
                    │   FastAPI Server  │
                    │   (web/app.py)    │
                    └────────┬─────────┘
                             │ asyncio.gather (parallel execution)
         ┌───────────────────┼───────────────────┐
         │                   │                   │
  ┌──────▼──────┐   ┌───────▼───────┐   ┌───────▼───────┐
  │  Heuristics  │   │   Network     │   │  Threat APIs   │
  │  (static)    │   │  (async I/O)  │   │   (optional)   │
  │              │   │               │   │               │
  │ • Raw IP     │   │ • Redirects   │   │ • VirusTotal   │
  │ • Entropy    │   │ • SSL cert    │   │ • URLScan.io   │
  │ • TLD check  │   │ • WHOIS age   │   │               │
  │ • Typosquat  │   │ • DNS resolve │   │ (graceful      │
  │ • Homoglyph  │   │ • Unreachable │   │  degradation)  │
  │ • Base64     │   │               │   │               │
  │ • Keywords   │   │               │   │               │
  └──────┬───────┘   └───────┬───────┘   └───────┬───────┘
         │                   │                   │
         └───────────────────┼───────────────────┘
                    ┌────────▼─────────┐
                    │     Scorer        │
                    │  Weighted 0–100   │
                    │  Low/Medium/High  │
                    └────────┬─────────┘
                             │
                    ┌────────▼─────────┐
                    │   JSON Response   │
                    │ + Component       │
                    │   Breakdown       │
                    └──────────────────┘
```

**All four engines run concurrently** via `asyncio.gather`. Scans complete in 1–5 seconds depending on network conditions.

---

##  Screenshots

<img width="1917" height="873" alt="image" src="https://github.com/user-attachments/assets/129f9f64-e8e8-4437-9eea-ad08d7d3a6f7" />
<img width="1915" height="872" alt="image" src="https://github.com/user-attachments/assets/44235709-97d3-4222-9626-c19e19e238d1" />




---

##  Features

### Static Analysis (zero network calls)
- Raw IP address detection in host position
- Shannon entropy analysis on path segments
- Suspicious TLD blacklist (`.top`, `.xyz`, `.zip`, `.tk`, and 30+ more)
- Typosquatting detection with Levenshtein distance + sliding window
- Brand impersonation in URL paths
- Homoglyph/IDN homograph attack detection (includes Cyrillic)
- Phishing keyword scanning (`login`, `verify`, `recover`, `secure`, etc.)
- Base64-encoded payload detection
- URL length and subdomain depth analysis

### Network Reconnaissance (async, non-executing)
- HTTP redirect chain tracing (max 5 hops, 3s timeout per hop)
- SSL/TLS certificate inspection (expiry, self-signed, issuer)
- WHOIS domain creation date lookup (flags domains < 7 days old)
- DNS resolution validation
- Host unreachability detection
- **SSRF protection** — blocks connections to private/internal IP ranges

### Threat Intelligence (optional)
- **VirusTotal v3** — aggregate detection stats from 70+ engines
- **URLScan.io** — live URL scanning with verdict retrieval
- Both gracefully degrade to "skipped" when API keys are missing

### Web Interface
- Dark-themed professional dashboard
- Single URL and batch scan modes (up to 100 URLs)
- Color-coded risk badges (green/yellow/red)
- Expandable per-component detail view
- Real-time batch progress bar
- Fully responsive design

---

##  Quick Start

### Prerequisites
- **Python 3.11+**
- **pip**

### Setup

```bash
# Clone the repository
git clone https://github.com/armand-vw/Malicious-URL-Scanner.git
cd Malicious-URL-Scanner

# Create and activate a virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate  # Linux/macOS
# .venv\Scripts\activate   # Windows

# Install dependencies
pip install -r requirements.txt

# (Optional) Configure threat intelligence APIs
cp .env.example .env
# Edit .env and add your API keys:
#   VT_API_KEY=your_virustotal_key
#   URLSCAN_API_KEY=your_urlscan_key

# Start the application
python main.py
```

The server auto-detects a free port and opens your browser automatically.

---

##  API Reference

### Health Check

```http
GET /health
```

**Response** `200 OK`
```json
{"status": "ok", "version": "1.0.0"}
```

---

### Scan Single URL

```http
POST /api/scan
Content-Type: application/json

{"url": "https://secure-paypai.top/login"}
```

**Response** `200 OK`
```json
{
  "url": "https://secure-paypai.top/login",
  "normalized_url": "https://secure-paypai.top/login",
  "final_score": 64.8,
  "risk_level": "High",
  "summary": "This URL is HIGH risk (score: 64.8/100). Strongly recommend avoiding it.",
  "components": [
    {
      "name": "Heuristics",
      "score": 65.0,
      "risk_level": "High",
      "details": [
        "Suspicious TLD: .top",
        "Potential typosquatting — similar to: paypal.com",
        "Suspicious keywords in path: login"
      ],
      "status": "completed"
    },
    {
      "name": "Network",
      "score": 25.0,
      "risk_level": "Low",
      "details": ["DNS resolution failed — domain may not exist"],
      "status": "completed"
    },
    {
      "name": "VirusTotal",
      "score": 0.0,
      "risk_level": "none",
      "details": ["Skipped — VT_API_KEY not set in environment"],
      "status": "skipped"
    },
    {
      "name": "URLScan.io",
      "score": 0.0,
      "risk_level": "none",
      "details": ["Skipped — URLSCAN_API_KEY not set in environment"],
      "status": "skipped"
    }
  ],
  "scan_duration_ms": 1385.5
}
```

---

### Batch Scan

```http
POST /api/scan/batch
Content-Type: application/json

{"urls": ["https://google.com", "https://paypai.top/login"]}
```

**Response** `200 OK` — Array of `ScanResult` objects (see above). Maximum 100 URLs per batch. Scrubbed at 5 concurrent scans.

---

##  Scoring Engine

| Component | Weight (with APIs) | Weight (no APIs) |
|---|---|---|
| Heuristics | 35% | 60% |
| Network | 30% | 40% |
| Threat APIs | 35% | — |

### Risk Thresholds

| Score Range | Level | Meaning |
|---|---|---|
| 0 – 30 | 🟢 **Low** | No significant risk indicators |
| 31 – 60 | 🟡 **Medium** | Suspicious patterns detected — exercise caution |
| 61 – 100 | 🔴 **High** | Multiple confirmed threats — avoid this URL |

### Combo Multiplier
When 3+ heuristic flags fire simultaneously on the same URL, a confidence multiplier (1.2×) is applied. At 4+ flags, the multiplier increases to 1.35×. This rewards unambiguous malicious URLs with higher scores.

---

##  Detection Capabilities

| Attack Type | Detected By | Example |
|---|---|---|
| **Typosquatting** | Heuristics (Levenshtein) | `paypai.com` → matches `paypal.com` |
| **Homoglyph attacks** | Heuristics (Cyrillic + ASCII) | `раyраl.com` (Cyrillic 'a') → matches `paypal.com` |
| **Brand impersonation** | Heuristics (path + domain) | `evil.com/paypal/login` |
| **Raw IP hosting** | Heuristics | `http://185.220.101.1/...` |
| **Excessive redirects** | Network | 5+ hop redirect chains |
| **Self-signed SSL** | Network | Fake certificates |
| **Day-old domains** | Network (WHOIS) | Domain registered < 7 days ago |
| **Encoded payloads** | Heuristics (entropy + base64) | Base64-encoded credentials in URL |
| **Phishing kits** | Heuristics (keywords) | `/login-verify?secure=update&account=locked` |
| **SSRF probing** | Network (blocked) | `http://127.0.0.1/admin` → rejected |

---

##  Security

- **No JS execution** — The scanner performs HTTP HEAD/GET only. No browser, no rendering engine, no script evaluation
- **SSRF protection** — All connections to private, loopback, link-local, and reserved IP ranges are blocked before any outbound request
- **3-second timeout** — Every network call has a strict deadline to prevent hanging
- **API key isolation** — Keys are read from environment variables at call time, never stored in code or logs
- **Graceful degradation** — All third-party API integrations fail silently when keys are missing; scoring weights redistribute automatically
- ** Privacy note** — When VT_API_KEY or URLSCAN_API_KEY are configured, scanned URLs are submitted to VirusTotal and/or URLScan.io for threat intelligence lookups

---

##  Project Structure

```
.
├── main.py                     # Entry point — free port detection + uvicorn
├── scanner/
│   ├── __init__.py             # Package exports
│   ├── schemas.py              # Pydantic request/response models
│   ├── heuristics.py           # Static analysis (11 checks, 400+ lines)
│   ├── network.py              # Async DNS, SSL, WHOIS, redirects + SSRF guard
│   ├── apis.py                 # VirusTotal v3 + URLScan.io (optional)
│   └── scorer.py               # Weighted aggregation + combo multiplier
├── web/
│   ├── __init__.py
│   ├── app.py                  # FastAPI server, routes, exception handlers
│   ├── templates/
│   │   └── index.html          # Jinja2 web UI
│   └── static/
│       ├── css/
│       │   └── style.css       # Dark professional theme (500+ lines)
│       └── js/
│           └── scanner.js      # Vanilla JS client (300+ lines)
├── requirements.txt
├── .env.example
├── .gitignore
├── LICENSE
├── CONTRIBUTING.md
└── README.md
```

---

##  Configuration

| Environment Variable | Required | Description |
|---|---|---|
| `VT_API_KEY` | No | VirusTotal v3 API key ([get one free](https://www.virustotal.com/gui/my-apikey)) |
| `URLSCAN_API_KEY` | No | URLScan.io API key ([get one free](https://urlscan.io/user/profile/)) |

Copy `.env.example` to `.env` and fill in your keys. The application functions fully without either key — third-party lookups are simply skipped and their weight redistributed.

---

##  Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, coding standards, and pull request guidelines.

Bug reports and feature requests are welcome via [GitHub Issues](https://github.com/armand-vw/Malicious-URL-Scanner/issues).

---

##  License

MIT © [Armand van Wyk](https://github.com/armand-vw)

---

<p align="center">
  <sub>Built with Python, FastAPI, and a healthy dose of paranoia.</sub>
</p>
