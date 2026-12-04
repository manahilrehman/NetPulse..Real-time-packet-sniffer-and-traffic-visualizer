# NetPulse

Real-Time Network Packet Sniffer & Traffic Visualizer designed to run locally on Windows, with a primary focus on inspecting HTTPS/TLS traffic (SNI extraction and encrypted payload visibility).

## Project Structure

```text
NetPulse-Project/
├── backend/
│   ├── __init__.py
│   └── week1_sniffer.py      # Week 1: Scapy live packet sniffer & TLS SNI parser
├── frontend/
│   └── .gitkeep              # Upcoming: Real-time web dashboard / visualizer
├── scripts/
│   └── .gitkeep              # Upcoming: Helper & launch scripts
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

## Week 1 Usage

Run from an **Administrator** PowerShell terminal:

```powershell
# Interactive interface selection (press Enter to auto-detect active Wi-Fi)
python backend/week1_sniffer.py

# Or pass CLI options:
python backend/week1_sniffer.py --auto
python backend/week1_sniffer.py --list
python backend/week1_sniffer.py --iface "Wi-Fi" --count 50
```
