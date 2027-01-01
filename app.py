"""NetPulse: Universal Application Entrypoint.

Run directly from the project root with:
    python app.py
Or via Uvicorn:
    uvicorn app:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import threading
import time
import webbrowser

_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

import uvicorn

from backend.week1_sniffer import is_admin, is_npcap_installed
from backend.week3_server import app, db  # noqa: F401 (re-exported for `uvicorn app:app`)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI options for launching NetPulse."""
    env_port = os.environ.get("PORT")
    default_port = int(env_port) if env_port and env_port.isdigit() else 8000
    default_host = os.environ.get("HOST") or ("0.0.0.0" if env_port else "127.0.0.1")

    parser = argparse.ArgumentParser(description="Start the NetPulse Web Dashboard.")
    parser.add_argument("--host", default=default_host, help="Bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=default_port, help="Bind port (default: 8000).")
    parser.add_argument(
        "--open",
        action="store_true",
        help="Automatically open the dashboard in your default web browser.",
    )
    return parser.parse_args(argv)


def _open_browser_when_ready(url: str) -> None:
    """Open the local dashboard URL shortly after Uvicorn starts."""
    time.sleep(1.5)
    webbrowser.open(url)


def main(argv: list[str] | None = None) -> int:
    """Start the NetPulse FastAPI + WebSocket dashboard server."""
    args = parse_args(argv)
    url = f"http://{args.host}:{args.port}"

    print("=" * 64)
    print("  NetPulse - Real-Time Packet & HTTPS/TLS Dashboard")
    print("=" * 64)
    print(f"  Dashboard URL : {url}")
    print(f"  Database      : {'Supabase / PostgreSQL' if db.is_postgres else f'SQLite ({db.db_path.name})'}")
    if sys.platform == "win32":
        admin_ok = is_admin()
        npcap_ok = is_npcap_installed()
        if admin_ok and npcap_ok:
            print("  Capture Mode  : Live Wi-Fi Capture Ready (Admin + Npcap)")
        else:
            print("  Capture Mode  : Demo / Sample Only (run PowerShell as Admin for live capture)")
    print("  Press Ctrl+C to stop the server.")
    print("=" * 64)

    if args.open:
        threading.Thread(target=_open_browser_when_ready, args=(url,), daemon=True).start()

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
