# PacketVision – Secured Live Network Packet Monitoring System

PacketVision is a cybersecurity monitoring dashboard supporting **both** an offline **Demo Mode** (simulated traffic) and a hardened **Live NIC Capture Mode** powered by Python, Scapy, Flask, and WebSockets.

## Project Files
- `index.html` — Responsive single-page dashboard (works standalone offline in Demo Mode, or connected to `server.py` for Live NIC capture).
- `server.py` — Hardened local capture server with token auth, `HttpOnly; SameSite=Strict` cookies, CSRF validation, per-request CSP nonces, WebSocket origin checks, BPF input allowlisting, and rotating audit logging.
- `detector.py` — Real-time sliding-window threat detector (`Port Scan Detected`, `SYN Flood`, `Suspicious DNS Query`, `DNS Query Spike`, `Large ICMP Packet`, `ICMP Flood`, `Possible ARP Spoofing`).
- `requirements.txt` — Python dependencies (`flask`, `flask-sock`, `scapy`).

## Security Controls Implemented
- **Localhost-Only Binding (`127.0.0.1:5000`)**: Prevents external LAN/WAN exposure of raw packet feeds.
- **Cryptographic Session Auth + Rate Limiting**: Generates a 256-bit startup `API_TOKEN`, exchanges it for an HMAC-signed `HttpOnly; SameSite=Strict` cookie, and locks out repeated failed auth attempts for 60s.
- **CSRF & Origin Protection**: State-changing POST endpoints require `X-CSRF-Token`; WebSocket `/ws` upgrades validate `Origin` and session cookies to block Cross-Site WebSocket Hijacking (CSWSH).
- **CSP Nonce & Security Headers**: Injects a per-request script nonce into `index.html`, plus `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- **Privacy Masking Mode**: One-click UI toggle masks external IPs, MAC addresses, and payload ASCII bytes in the table, hex viewer, and CSV/JSON exports.
- **Audit Trail**: Records auth, capture, and security events to `logs/audit.log` and displays recent events in the **Security Shield** modal.

## Setup & Running Live Capture

### 1. Prerequisites
- **Python 3.9+**
- **Windows**: Install [Npcap](https://npcap.com/) (select *"Install Npcap in WinPcap API-compatible Mode"*).
- **Linux / macOS**: `libpcap` (typically pre-installed).

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the Secured Capture Server
- **Windows (PowerShell as Administrator)**:
  ```powershell
  python server.py
  ```
- **Linux / macOS**:
  ```bash
  sudo python3 server.py
  ```

### 4. Open Dashboard
Copy the **Quick Unlock** URL printed in the `server.py` terminal (or open `http://127.0.0.1:5000` and paste the Access Token when prompted).

> **Disclaimer:** Only capture or monitor networks you own or have explicit authorization to analyze.
