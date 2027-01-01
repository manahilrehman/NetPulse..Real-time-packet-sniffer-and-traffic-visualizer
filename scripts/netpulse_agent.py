"""NetPulse Commercial Local Capture Agent.

Runs on a user's Windows PC (with Npcap + Administrator privileges for live
Wi-Fi capture, or --sample for offline testing) and streams parsed packet
telemetry + payload inspection results to a NetPulse cloud or local server
over HTTPS/HTTP using the user's personal Agent Token.

Usage:
    python scripts/netpulse_agent.py --server http://127.0.0.1:8000 --token np_agent_...
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import sys
import time
import urllib.error
import urllib.request
from typing import Any

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scapy.all import sniff  # type: ignore

from backend.week1_sniffer import (
    detect_active_wifi_interface,
    find_interface_by_query,
    is_admin,
    is_npcap_installed,
    list_network_interfaces,
    parse_packet,
)
from backend.week2_analyzer import classify_ip_scope, extract_packet_fields
from backend.week2_demo import build_sample_packets
from backend.week2_payload import inspect_packet_payload


def serialize_packet_for_agent(pkt: Any) -> dict[str, Any] | None:
    """Convert a Scapy packet into a safe JSON packet telemetry payload."""
    pkt_ts = float(pkt.time) if hasattr(pkt, "time") else time.time()
    fields = extract_packet_fields(pkt, timestamp=pkt_ts)
    if fields is None:
        return None
    src_ip, dst_ip, protocol, size_bytes, resolved_ts = fields
    parsed = parse_packet(pkt)
    payload_res = inspect_packet_payload(pkt, parsed=parsed, max_preview_chars=160)
    sni = payload_res.metadata.get("sni")
    if not sni and parsed and parsed.info.startswith("SNI: "):
        sni = parsed.info.split(" | ", 1)[0].removeprefix("SNI: ").strip() or None

    return {
        "timestamp": parsed.timestamp if parsed else None,
        "epoch_time": resolved_ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": parsed.src_port if parsed else "-",
        "dst_port": parsed.dst_port if parsed else "-",
        "protocol": protocol,
        "size_bytes": size_bytes,
        "info": parsed.info if parsed else payload_res.preview,
        "sni": sni,
        "is_encrypted": payload_res.is_encrypted or protocol == "HTTPS/TLS",
        "headers": {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_scope": classify_ip_scope(src_ip),
            "dst_scope": classify_ip_scope(dst_ip),
            "src_port": parsed.src_port if parsed else "-",
            "dst_port": parsed.dst_port if parsed else "-",
            "protocol": protocol,
            "size_bytes": size_bytes,
            "transport": protocol,
        },
        "payload": payload_res.to_dict(),
    }


def push_batch(
    server_url: str,
    agent_token: str,
    agent_name: str,
    batch: list[dict[str, Any]],
) -> dict[str, Any]:
    """Send a batch of serialized packets to /api/agent/ingest."""
    url = server_url.rstrip("/") + "/api/agent/ingest"
    body = json.dumps(
        {
            "agent_name": agent_name,
            "packets": batch,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Agent-Token": agent_token,
        },
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=10.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="NetPulse Local Capture Agent (streams Wi-Fi packets to your NetPulse server)."
    )
    parser.add_argument("--server", default="http://127.0.0.1:8000", help="NetPulse server URL.")
    parser.add_argument("--token", required=True, help="Your personal Agent Token from Connect Agent tab.")
    parser.add_argument("--iface", default=None, help="Optional interface index or name.")
    parser.add_argument("--count", type=int, default=0, help="Stop after N packets (0 = continuous).")
    parser.add_argument("--batch-size", type=int, default=10, help="Packets per upload batch (default: 10).")
    parser.add_argument("--sample", action="store_true", help="Stream sample packets instead of live Wi-Fi capture.")
    parser.add_argument("--name", default=f"Agent ({socket.gethostname()})", help="Friendly agent label.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.sample:
        print(f"[NetPulse Agent] Streaming sample packets to {args.server} as '{args.name}'...")
        serialized = [
            item for pkt in build_sample_packets() if (item := serialize_packet_for_agent(pkt)) is not None
        ]
        try:
            res = push_batch(args.server, args.token, args.name, serialized)
        except urllib.error.HTTPError as exc:
            print(f"[ERROR] Server rejected upload ({exc.code}): {exc.read().decode('utf-8', errors='replace')}", file=sys.stderr)
            return 1
        except urllib.error.URLError as exc:
            print(f"[ERROR] Could not reach server {args.server}: {exc}", file=sys.stderr)
            return 1
        print(
            f"[NetPulse Agent] Uploaded {res.get('ingested_packets', 0)} packets "
            f"(alerts triggered: {res.get('alerts_triggered', 0)}, account: {res.get('owner')})."
        )
        return 0

    if sys.platform == "win32" and (not is_npcap_installed() or not is_admin()):
        print(
            "[ERROR] Live capture requires Npcap and Administrator privileges on Windows.\n"
            "Re-run PowerShell as Administrator, or test with '--sample'.",
            file=sys.stderr,
        )
        return 1

    interfaces = list_network_interfaces()
    selected = (
        find_interface_by_query(interfaces, args.iface)
        if args.iface
        else detect_active_wifi_interface(interfaces)
    )
    if selected is None:
        print("[ERROR] Could not find a capture-capable interface.", file=sys.stderr)
        return 1

    print(f"[NetPulse Agent] Live capturing on '{selected.friendly_name}' -> {args.server}")
    print("[NetPulse Agent] Press Ctrl+C to stop.")

    buffer: list[dict[str, Any]] = []
    batch_size = max(1, args.batch_size)

    def flush() -> None:
        if not buffer:
            return
        to_send = list(buffer)
        buffer.clear()
        try:
            res = push_batch(args.server, args.token, args.name, to_send)
            print(
                f"[NetPulse Agent] Uploaded {res.get('ingested_packets', 0)} pkts "
                f"(alerts: {res.get('alerts_triggered', 0)})",
                flush=True,
            )
        except Exception as exc:
            print(f"[WARN] Upload failed: {exc}", file=sys.stderr)

    def on_packet(pkt: Any) -> None:
        item = serialize_packet_for_agent(pkt)
        if item is not None:
            buffer.append(item)
            if len(buffer) >= batch_size:
                flush()

    sniff_kwargs: dict[str, Any] = {
        "iface": selected.scapy_iface,
        "prn": on_packet,
        "store": False,
    }
    if args.count > 0:
        sniff_kwargs["count"] = args.count

    try:
        sniff(**sniff_kwargs)
    except KeyboardInterrupt:
        pass
    finally:
        flush()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
