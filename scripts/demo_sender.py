"""NetPulse Week 4: Controlled Classroom & Offline Demo Traffic Sender.

Generates controlled test traffic for demonstration and testing:
  1. A sample unencrypted plaintext payload
  2. A small valid PNG image payload
  3. A rapid burst of packets to trigger the Rush / Anomaly Detector
  4. Optional sample HTTPS/TLS traffic when offline

Supports two delivery modes:
  - api    : Calls POST /api/demo/send on the running NetPulse server so packets
             appear immediately in the dashboard alongside live HTTPS traffic.
  - socket : Sends real TCP/UDP packets over local sockets (e.g. 127.0.0.1)
             for live Loopback interface capture testing.
  - auto   : Uses 'api' if the NetPulse server is reachable, else 'socket'.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from backend.week2_demo import _build_sample_png


def build_tiny_png(width: int = 48, height: int = 48) -> bytes:
    """Return a valid renderable RGBA PNG image using the shared generator."""
    return _build_sample_png(width=width, height=height)


def build_demo_text_payload() -> bytes:
    """Return a clean plaintext test payload for inspection."""
    return (
        b"POST /demo HTTP/1.1\r\n"
        b"Host: netpulse.local\r\n\r\n"
        b"NetPulse demo plaintext payload"
    )


def _urlopen_no_proxy(req: urllib.request.Request, timeout: float = 5.0) -> tuple[int, dict[str, Any]]:
    """Send an HTTP request directly to localhost without system proxy interference."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, json.loads(raw) if raw else {}


def is_server_reachable(server_url: str) -> bool:
    """Return True if the NetPulse Week 3 FastAPI server responds on /api/health."""
    url = server_url.rstrip("/") + "/api/health"
    req = urllib.request.Request(url, method="GET")
    try:
        status, body = _urlopen_no_proxy(req, timeout=2.0)
        return status == 200 and body.get("status") == "ok"
    except Exception:
        return False


def send_via_api(
    server_url: str,
    *,
    burst_count: int,
    source_ip: str,
    include_tls: bool,
    include_port_scan: bool,
    reset: bool,
) -> dict[str, Any]:
    """Inject controlled demo packets through the running NetPulse server API."""
    url = server_url.rstrip("/") + "/api/demo/send"
    payload = json.dumps(
        {
            "burst_count": burst_count,
            "source_ip": source_ip,
            "include_tls": include_tls,
            "include_port_scan": include_port_scan,
            "reset": reset,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    _, data = _urlopen_no_proxy(req, timeout=10.0)
    return data


def _start_local_sink(host: str, port: int, stop_event: threading.Event) -> list[threading.Thread]:
    """Start temporary TCP and UDP loopback listeners so socket tests connect cleanly."""
    threads: list[threading.Thread] = []

    def udp_sink() -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            sock.settimeout(0.2)
            while not stop_event.is_set():
                try:
                    sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
        finally:
            sock.close()

    def tcp_sink() -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            sock.listen(32)
            sock.settimeout(0.2)
            while not stop_event.is_set():
                try:
                    conn, _ = sock.accept()
                    with conn:
                        conn.settimeout(0.5)
                        try:
                            conn.recv(4096)
                        except OSError:
                            pass
                except socket.timeout:
                    continue
                except OSError:
                    break
        finally:
            sock.close()

    for target_fn in (udp_sink, tcp_sink):
        t = threading.Thread(target=target_fn, daemon=True)
        t.start()
        threads.append(t)
    time.sleep(0.1)
    return threads


def send_via_sockets(
    target_host: str,
    target_port: int,
    *,
    burst_count: int,
    start_local_sink: bool = True,
) -> dict[str, Any]:
    """Transmit real TCP/UDP plaintext, PNG image, and burst packets over sockets."""
    stop_event = threading.Event()
    sink_threads: list[threading.Thread] = []
    if start_local_sink and target_host in ("127.0.0.1", "localhost"):
        try:
            sink_threads = _start_local_sink(target_host, target_port, stop_event)
        except OSError:
            sink_threads = []

    text_payload = build_demo_text_payload()
    png_payload = build_tiny_png()

    sent_packets = 0
    try:
        # 1. Send plaintext over TCP (or UDP fallback if TCP listener unavailable)
        try:
            with socket.create_connection((target_host, target_port), timeout=1.5) as tcp_sock:
                tcp_sock.sendall(text_payload)
                sent_packets += 1
        except OSError:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
                udp_sock.sendto(text_payload, (target_host, target_port))
                sent_packets += 1

        # 2. Send PNG image signature payload
        try:
            with socket.create_connection((target_host, target_port), timeout=1.5) as tcp_sock:
                tcp_sock.sendall(png_payload)
                sent_packets += 1
        except OSError:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
                udp_sock.sendto(png_payload, (target_host, target_port))
                sent_packets += 1

        # 3. Send rapid burst of UDP packets to trigger rush/anomaly detection
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as burst_sock:
            for idx in range(burst_count):
                msg = f"NETPULSE_BURST_PKT_{idx + 1:03d}".encode("ascii")
                burst_sock.sendto(msg, (target_host, target_port))
                sent_packets += 1
                time.sleep(0.01)
    finally:
        stop_event.set()
        for t in sink_threads:
            t.join(timeout=1.0)

    return {
        "mode": "socket",
        "target": f"{target_host}:{target_port}",
        "text_bytes": len(text_payload),
        "png_bytes": len(png_payload),
        "burst_packets": burst_count,
        "total_transmissions": sent_packets,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI options for the Week 4 demo traffic sender."""
    parser = argparse.ArgumentParser(
        description="NetPulse Week 4: Send controlled demo text, image, and burst traffic."
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "api", "socket"),
        default="auto",
        help="Delivery mode: 'api' injects into running server, 'socket' sends real loopback packets, 'auto' picks api if server is up (default: auto).",
    )
    parser.add_argument(
        "--server",
        default="http://127.0.0.1:8000",
        help="NetPulse Week 3 server base URL for 'api' mode (default: http://127.0.0.1:8000).",
    )
    parser.add_argument(
        "--target",
        default="127.0.0.1",
        help="Destination IP for 'socket' mode (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=9999,
        help="Destination port for 'socket' mode (default: 9999).",
    )
    parser.add_argument(
        "--burst-count",
        type=int,
        default=20,
        help="Number of rapid burst packets to send for rush/anomaly alert (default: 20).",
    )
    parser.add_argument(
        "--source-ip",
        default="198.51.100.88",
        help="Source IP label used in 'api' mode for the simulated burst (default: 198.51.100.88).",
    )
    parser.add_argument(
        "--include-tls",
        action="store_true",
        help="Also include sample HTTPS/TLS ClientHello & encrypted data packets in 'api' mode.",
    )
    parser.add_argument(
        "--include-port-scan",
        action="store_true",
        help="Also include multi-port probe packets to trigger PORT_SCAN detection in 'api' mode.",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Clear existing dashboard packets before injecting demo traffic in 'api' mode.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run the controlled demo traffic sender."""
    args = parse_args(argv)
    chosen_mode = args.mode
    if chosen_mode == "auto":
        chosen_mode = "api" if is_server_reachable(args.server) else "socket"

    if chosen_mode == "api":
        try:
            result = send_via_api(
                args.server,
                burst_count=max(2, args.burst_count),
                source_ip=args.source_ip,
                include_tls=args.include_tls,
                include_port_scan=args.include_port_scan,
                reset=args.reset,
            )
        except urllib.error.URLError as exc:
            print(
                f"[ERROR] Could not reach NetPulse server at {args.server}: {exc}\n"
                "Start the server first with: python backend/week3_server.py\n"
                "Or run with: python scripts/demo_sender.py --mode socket",
                file=sys.stderr,
            )
            return 1

        print("[NetPulse Demo Sender] Mode: API (injected into running NetPulse dashboard)")
        print(f"  Server URL       : {args.server}")
        print(f"  Packets Injected : {result.get('sent_packets', 0)}")
        print(f"  Alerts Triggered : {result.get('alerts_triggered', 0)}")
        print("  Payloads Sent    : Plaintext HTTP/Text, Generated PNG (48x48), Packet Burst")
        if args.include_tls:
            print("                     + Sample HTTPS/TLS ClientHello & Encrypted Data")
        if args.include_port_scan:
            print("                     + Multi-Port Scan Probes (PORT_SCAN Alert)")
        return 0

    print(f"[NetPulse Demo Sender] Mode: Socket ({args.target}:{args.port})")
    summary = send_via_sockets(
        args.target,
        args.port,
        burst_count=max(2, args.burst_count),
    )
    print(f"  Plaintext Sent   : {summary['text_bytes']} bytes")
    print(f"  PNG Image Sent   : {summary['png_bytes']} bytes (valid 48x48 PNG)")
    print(f"  Burst Packets    : {summary['burst_packets']} rapid UDP packets")
    print(f"  Total Transfers  : {summary['total_transmissions']}")
    print("  Tip: Start NetPulse server and capture on Loopback to see socket packets live,")
    print("       or run while the server is running with '--mode api' to inject alongside Wi-Fi HTTPS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
