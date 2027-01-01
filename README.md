# NetPulse

Real-Time Network Packet Sniffer, Traffic Analyzer & Web Dashboard designed to run locally on Windows, with primary focus on HTTPS/TLS inspection (SNI extraction and encrypted payload visibility), anomaly/rush detection, and live browser visualization.

## Project Structure

```text
NetPulse-Project/
├── backend/
│   ├── __init__.py
│   ├── database.py           # Commercial layer: SQLite users, auth tokens & session history
│   ├── tools.py              # All-in-One Toolkit: SSL, DNS, IP/CIDR, Port, Codec & PCAP parser
│   ├── week1_sniffer.py      # Week 1: Scapy live packet sniffer & TLS SNI parser
│   ├── week2_analyzer.py     # Week 2: Traffic stats, protocol breakdown & rolling PPS
│   ├── week2_anomaly.py      # Week 2: Rolling-window rush, spike & flood detector
│   ├── week2_payload.py      # Week 2: Encrypted TLS & plaintext/image payload inspector
│   ├── week2_demo.py         # Week 2: Live/fallback CLI summary demo
│   └── week3_server.py       # Week 3: FastAPI REST & WebSocket backend server
├── frontend/
│   ├── index.html            # Real-time 3D web dashboard UI
│   ├── styles.css            # 3D spatial glass styling & layout
│   ├── topology3d.js         # Interactive 3D network topology & live packet arcs
│   └── app.js                # WebSocket client, Chart.js, tools & packet inspector
├── scripts/
│   ├── .gitkeep
│   ├── demo_sender.py        # Week 4: Controlled test traffic sender (text, PNG, burst)
│   └── netpulse_agent.py     # Commercial local capture agent streaming to server API
├── app.py                    # Simple universal launcher (`python app.py`)
├── start_netpulse.bat        # One-click Windows launcher (opens browser automatically)
├── DEMO_GUIDE.md             # Week 4: Classroom demo & viva walkthrough
├── PROJECT_EXPLANATION_AND_PRESENTATION.md  # Complete beginner guide & presentation script
├── requirements.txt          # Python dependencies
└── README.md
```

## Prerequisites (Windows)

1. **Python 3.10+** (verified on Python 3.13)
2. **Npcap** (required by Scapy for live packet capture on Windows):
   - Download from https://npcap.com/
   - During installation, enable **"Install Npcap in WinPcap API-compatible Mode"** if needed.
3. **Administrator Privileges**:
   - Live packet capture on Windows interfaces requires running your terminal (PowerShell or Command Prompt) **as Administrator**.

## Setup

```powershell
pip install -r requirements.txt
```

## Week 1 Usage (CLI Sniffer)

Run from an **Administrator** PowerShell terminal:

```powershell
# Interactive interface selection (press Enter to auto-detect active Wi-Fi)
python backend/week1_sniffer.py

# Or pass CLI options:
python backend/week1_sniffer.py --auto
python backend/week1_sniffer.py --list
python backend/week1_sniffer.py --iface "Wi-Fi" --count 50
```

## Week 2 Usage (Analyzer, Anomaly & Payload Demo)

```powershell
# Attempts short live capture and falls back to sample packets if needed
python backend/week2_demo.py

# Run directly on built-in sample packets
python backend/week2_demo.py --sample-only
```

## Quick Launch (Recommended)

Open PowerShell **as Administrator** in the project root (for live Wi-Fi capture) and run:

```powershell
python app.py
```

Or simply right-click **`start_netpulse.bat`** → **Run as Administrator** to launch the server and open `http://127.0.0.1:8000` automatically.

## Week 3 Usage (Web Dashboard)

You can also start the server directly via `backend/week3_server.py` or Uvicorn:

```powershell
python backend/week3_server.py
# or
uvicorn app:app --host 127.0.0.1 --port 8000
```

Then open your browser to:

```text
http://127.0.0.1:8000
```

From the dashboard you can:
- Select a network interface and click **Start Capture** / **Stop Capture** (or click **Load Sample** if running without Administrator privileges).
- View real-time **Rolling PPS**, **Protocol Breakdown** charts, and **Anomaly / Rush Alerts**.
- Filter the **Live Packet Stream** by protocol, IP, port, SNI, or payload text, and click any packet row to open the **Packet Inspector**.
- Export the captured session using **Export CSV** or **Export JSON**.
