# 🛡️ Network Scanner

A web-based network scanning application that discovers devices on your local network, performs vulnerability assessments using Nmap, and provides AI-powered security analysis in plain language.

![Dark Theme UI](https://img.shields.io/badge/UI-Dark%20Theme-0a0e1a?style=flat-square)
![Node.js](https://img.shields.io/badge/Node.js-v18+-339933?style=flat-square&logo=node.js&logoColor=white)
![Nmap](https://img.shields.io/badge/Nmap-Required-4682B4?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?style=flat-square&logo=windows&logoColor=white)
![AI](https://img.shields.io/badge/AI-Security%20Analysis-8B5CF6?style=flat-square)

---

## ✨ Features

- **Host Discovery** — Automatically scans your local subnet to find all connected devices
- **Vulnerability Scanning** — Uses Nmap NSE scripts (`--script vuln`) to detect known CVEs
- **Real-Time Updates** — WebSocket-powered live scan progress and results
- **AI Security Analysis** — Get plain-language security advice for each device, powered by AI
- **Two Scan Modes**:
  - ⚡ **Quick** — Fast port scan + service detection (~30s per host)
  - 🛡️ **Full** — Deep vulnerability scan with NSE scripts (~2-5min per host)
- **Auto-Detection** — Automatically detects your local network interface and subnet
- **Device Identification** — Shows IP, MAC address, vendor, hostname, and open ports
- **Self-Device Recognition** — Identifies and labels your own machine in the device list
- **Security First** — Only scans private/local networks (RFC 1918)
- **Responsive UI** — Premium dark-themed interface with glassmorphism and smooth animations

---

## 🚀 Quick Start

### Prerequisites

1. **Node.js** v18 or higher — [Download](https://nodejs.org/)
2. **Nmap** — [Download](https://nmap.org/download.html)
   - During installation, make sure to install **Npcap** (included in the installer)

### Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/network-scan.git
cd network-scan

# Install dependencies
npm install

# Start the server
node server.js
```

Open **http://127.0.0.1:3001** in your browser.

> **Note:** For full scan capabilities (OS detection, SYN scans), run your terminal **as Administrator**.

---

## 🏗️ Architecture

```
network-scan/
├── server.js              # Express + WebSocket server, AI job API
├── src/
│   ├── scanner.js         # Nmap wrapper (discovery + vuln scanning)
│   ├── utils.js           # Network detection, IP validation, sanitization
│   └── ai.js              # AI-powered device security analysis
├── public/
│   ├── index.html         # Main page (dark theme UI)
│   ├── styles.css         # Premium CSS (glassmorphism, animations)
│   └── app.js             # Frontend WebSocket client + UI logic
├── package.json
└── .gitignore
```

### Tech Stack

| Layer      | Technology             | Purpose                          |
|------------|------------------------|----------------------------------|
| Frontend   | Vanilla HTML/CSS/JS    | No build step, lightweight       |
| Backend    | Node.js + Express      | Static file serving + REST API   |
| Real-time  | WebSocket (`ws`)       | Live scan progress streaming     |
| Scanning   | Nmap (child_process)   | Network discovery + vuln checks  |
| Parsing    | xml2js                 | Nmap XML output → JSON           |
| AI         | OpenAI SDK             | Per-device security analysis     |

---

## 📖 How It Works

1. **User clicks "Scan Network"** → frontend sends `scan:start` via WebSocket
2. **Phase 1 — Host Discovery** → runs `nmap -sn -T4 <subnet>` to find alive hosts
3. **Phase 2 — Port/Vuln Scan** → for each host, runs:
   - Quick: `nmap -sV -F -T4 <ip>` (top 100 ports + service detection)
   - Full: `nmap -sV -T4 --script vuln <ip>` (service detection + vulnerability scripts)
4. **Results stream in real-time** → device cards, open ports, and vulnerability reports appear live
5. **AI Analysis** → click the "✨ AI Analysis" tab on any device to get a plain-language security report
6. **Scan log** shows raw Nmap output so you can see exactly what's happening

---

## 🤖 AI Security Analysis

Each scanned device can be analyzed by AI to provide:

- **Device identification** — What the device likely is (router, PC, phone, IoT, etc.)
- **Port explanations** — What each open port/service means in simple terms
- **Vulnerability breakdown** — Plain-language explanation of any CVEs found
- **Overall security rating** — Safe / Moderate Risk / High Risk
- **Actionable recommendations** — 2-4 specific steps to improve security
- **Self-device awareness** — Special context when analyzing your own machine

### How the AI API Works

The AI analysis uses an **OpenAI-compatible API** with the `Step-3.5-Flash` model (via [pawan.krd](https://api.pawan.krd)). Here's the flow:

```
┌─────────┐      POST /api/ai-analyze       ┌──────────┐     chat.completions     ┌──────────┐
│ Frontend │  ──────────────────────────────► │  Server  │  ────────────────────►   │  AI API  │
│ (app.js) │                                 │(server.js)│                         │(pawan.krd)│
│          │  ◄────── { jobId, status }       │          │  ◄──── analysis text     │          │
│          │                                 │  ai.js   │                          │          │
│          │   GET /api/ai-status/:ip (poll)  │          │                          │          │
│          │  ──────────────────────────────► │          │                          │          │
│          │  ◄────── { analysis }            │          │                          │          │
└─────────┘                                  └──────────┘                          └──────────┘
```

1. **User clicks "✨ AI Analysis"** on a device → frontend sends a `POST /api/ai-analyze` request with the device info and scan results
2. **Server starts a background job** — the analysis runs asynchronously so the API responds immediately with `{ status: "processing" }`
3. **AI prompt is built** (`src/ai.js`) — device details, open ports, vulnerabilities, and scan type are assembled into a detailed cybersecurity prompt
4. **Request sent to AI API** — uses the OpenAI SDK (`openai` package) pointed at `https://api.pawan.krd/v1` with the `Step-3.5-Flash` model
5. **Frontend polls for results** — sends `GET /api/ai-status/:ip` every few seconds until the job completes
6. **Analysis is cached** in-memory (`Map`) — subsequent requests for the same device return the cached result instantly. Cache is cleared when a new scan starts.

### API Endpoints

| Method | Endpoint               | Description                                          |
|--------|------------------------|------------------------------------------------------|
| `POST` | `/api/ai-analyze`      | Start an AI analysis job for a device                |
| `GET`  | `/api/ai-status/:ip`   | Poll the status/result of an analysis job            |
| `GET`  | `/api/network-info`    | Get detected network interface and subnet            |
| `GET`  | `/api/nmap-status`     | Check if Nmap is installed and get its version       |

---

## ⚙️ Configuration

| Environment Variable | Default | Description                |
|----------------------|---------|----------------------------|
| `PORT`               | `3001`  | Server port                |

Example:
```bash
# Custom port
set PORT=8080 && node server.js
```

---

## 🔒 Security

- **Private networks only** — Rejects any target outside RFC 1918 ranges (`192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`)
- **Input sanitization** — All user inputs are validated to prevent command injection
- **Localhost binding** — Server binds to `127.0.0.1` only (not exposed externally)
- **Single scan lock** — Only one scan can run at a time to prevent resource abuse
- **No authentication** — Designed for trusted local network use only

---

## 🛠️ Scan Types Explained

### ⚡ Quick Scan
- Scans the **top 100 ports** (`-F` flag)
- Detects **service versions** (`-sV`)
- Fast: ~30 seconds per host
- No vulnerability scripts

### 🛡️ Full Scan
- Scans the **top 1000 ports** (default)
- Detects **service versions** (`-sV`)
- Runs **NSE vulnerability scripts** (`--script vuln`)
- Detects: Heartbleed, EternalBlue, SMB vulns, SSL issues, and more
- Slower: ~2-5 minutes per host

---

## 📋 Detected Information

### Per Device
- IP Address
- MAC Address
- Vendor (manufacturer)
- Hostname
- Online/offline status
- Open ports with service names and versions

### Vulnerabilities (Full Scan)
- CVE references
- Severity levels (Critical / High / Medium / Low)
- Detailed script output
- Affected port and service

### AI Analysis
- Device type identification
- Security risk rating
- Plain-language port and vulnerability explanations
- Personalized security recommendations

---

## 📄 License

MIT

---

## ⚠️ Disclaimer

This tool is intended for **authorized network scanning only**. Only scan networks you own or have explicit permission to test. Unauthorized network scanning may be illegal in your jurisdiction.
