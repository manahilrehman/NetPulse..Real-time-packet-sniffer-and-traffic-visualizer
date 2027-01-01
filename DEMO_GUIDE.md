# NetPulse — Classroom Demo & Viva Guide

## 1. Quick Start on Windows (3 Steps)

1. **Open PowerShell as Administrator** in the project folder (`d:\NetPulse-Project`).
   *(Administrator privileges + [Npcap](https://npcap.com/) are required for live packet capture on Windows. If running without Administrator rights, you can still use **Load Sample** or **Send Demo** in the dashboard.)*
2. **Start the NetPulse server** with one simple command:
   ```powershell
   python app.py
   ```
   *(Or right-click `start_netpulse.bat` → **Run as Administrator** to launch and open the browser automatically.)*
3. **Open the dashboard** in your browser:
   ```text
   http://127.0.0.1:8000
   ```

*(Optional CLI helper)* In a second terminal, you can send controlled test traffic (plaintext + generated PNG image + burst alert) alongside live HTTPS traffic at any time:
```powershell
python scripts/demo_sender.py
```

---

## 2. What to Show the Instructor (Live Demo Walkthrough)

1. **Live HTTPS/TLS Monitoring & Domain Intelligence (Primary)**
   - Confirm your active **Wi-Fi** interface is auto-selected (`[AUTO]`) in the top bar (optionally pick a BPF preset like `All Traffic` or `HTTPS Only (443)`) and click **Start Capture**.
   - Open 2–3 HTTPS sites (e.g., `https://github.com`, `https://wikipedia.org`) in another tab.
   - Show the **Protocol Breakdown** chart, **Rolling Traffic Rate (PPS)** line chart, and **Top Observed Domains (TLS SNI & DNS)** + **Top Source Talkers & Network Scope** (`LAN / Private` vs `Public`).
   - Click an `HTTPS/TLS` row to open the **Packet Inspector** and point out the **Encrypted HTTPS/TLS Traffic** notice confirming that payload bytes are encrypted/protected (and Hex/ASCII dump is safely redacted).

2. **Controlled Test Traffic: Plaintext, Live Image Preview, Hex Dump & Security Alerts**
   - Click **Send Demo** in the top bar — a confirmation toast appears (`Demo Traffic Sent`) with a one-click **Inspect PNG** shortcut.
   - **Decoded Image Preview & Hex Dump**: Click **Inspect PNG** (or click the `image/png` row) to show the **actual decoded 64x64 PNG image thumbnail** rendered from captured bytes, plus switch to the **Hex / ASCII Dump** tab to show classic Wireshark-style offset + hex + ASCII bytes.
   - **Plaintext Inspection**: Filter or click the `TCP` port `80` `POST /demo` packet to show `Status: PLAINTEXT`, `Content-Type: text/http`, and readable text preview.
   - **Multi-Rule Security Alerts**: Point out **Security & Rush Alerts** showing both the `TRAFFIC_BURST` (`198.51.100.88`) and `PORT_SCAN` (`203.0.113.55` probing 12 distinct service ports). Click any alert's IP to filter the table to that host.

3. **Filtering, Exports & Audit Report**
   - Demonstrate filtering the table by protocol (`HTTPS/TLS`), search text (`image/png`, IP, SNI), or clicking any domain/IP in the Top Observed Domains / Top Talkers cards.
   - Click **CSV**, **JSON**, or **Report** (opens a printable HTML Security & Traffic Audit Report in a new tab).

---

## 3. Common Viva / Demo Questions & Short Answers

- **Q: Can NetPulse decrypt HTTPS traffic?**
  **A:** No—and it is not supposed to. NetPulse operates passively at the packet layer. For HTTPS/TLS, it inspects unencrypted handshake metadata (such as the **SNI** hostname in TLS `ClientHello`) and explicitly marks application payloads as **encrypted/protected** instead of attempting decryption or MitM interception.

- **Q: How does the Payload Inspector detect images or plaintext without trusting file extensions?**
  **A:** `backend/week2_payload.py` checks TLS record headers/ports first, then checks binary **magic-byte signatures** (`PNG`, `JPEG`, `GIF`, `WebP`) and parses header dimensions (`IHDR`, `SOF0`, `GIF89a`, `VP8X`), safely renders verified small unencrypted images, builds a bounded Hex/ASCII dump, and validates UTF-8 printability for HTTP/JSON/text.

- **Q: What security threats can NetPulse detect?**
  **A:** `backend/week2_anomaly.py` runs rolling-window multi-rule detection per source IP: **Traffic Bursts** (`TRAFFIC_BURST`), **Packet Floods** (`PACKET_FLOOD`), **Baseline Spikes** (`TRAFFIC_SPIKE`), **Port Scanning** (`PORT_SCAN` across distinct target ports while ignoring normal server ephemeral replies), and **DNS Floods** (`DNS_FLOOD`).

- **Q: How does real-time streaming from Scapy to the browser work without blocking?**
  **A:** `backend/week3_server.py` runs Scapy's `AsyncSniffer` in a background thread and pushes packet/alert/stats events to connected browser WebSocket queues on FastAPI's `asyncio` event loop via `loop.call_soon_threadsafe(...)`.

- **Q: What if the classroom network blocks traffic or we don't have Administrator rights?**
  **A:** Use **Load Sample** or **Send Demo** in the dashboard (or `python scripts/demo_sender.py` / `python backend/week2_demo.py --sample-only`) to demonstrate all charts, security alerts, image preview, hex dump, and audit reports deterministically.
