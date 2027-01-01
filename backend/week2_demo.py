"""NetPulse Week 2: End-to-End Pipeline Demo.

Runs Week 2 Traffic Analyzer, Rush/Anomaly Detector, and Payload Inspector
against live captured packets when available, with an automatic quick fallback
to realistic sample packets if no live traffic arrives (or capture lacks privileges).
"""

from __future__ import annotations

import argparse
from pathlib import Path
import struct
import sys
import time
import zlib
from typing import Any

# Allow running directly as `python backend/week2_demo.py` as well as `-m backend.week2_demo`.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scapy.all import DNS, DNSQR, ICMP, IP, Raw, TCP, UDP, sniff  # type: ignore
from scapy.error import Scapy_Exception  # type: ignore

from backend.week1_sniffer import (
    detect_active_wifi_interface,
    find_interface_by_query,
    is_admin,
    is_npcap_installed,
    list_network_interfaces,
)
from backend.week2_analyzer import (
    TrafficAnalyzer,
    extract_packet_fields,
    format_stats_summary,
)
from backend.week2_anomaly import RushAnomalyDetector, format_alerts_summary
from backend.week2_payload import (
    PayloadInspectionResult,
    format_payload_summary,
    inspect_packet_payload,
)


def _build_tls_client_hello(hostname: str) -> bytes:
    """Construct a minimal valid TLS 1.2 ClientHello payload with an SNI extension."""
    host_bytes = hostname.encode("ascii")
    sni_entry = struct.pack("!BH", 0x00, len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    body = (
        struct.pack("!H", 0x0303)  # Client version TLS 1.2
        + (b"\x11" * 32)  # Random
        + b"\x00"  # Session ID length = 0
        + struct.pack("!HH", 2, 0x1301)  # Cipher suites: TLS_AES_128_GCM_SHA256
        + b"\x01\x00"  # Compression methods: null
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def _build_sample_png(width: int = 48, height: int = 48) -> bytes:
    """Construct a valid, renderable RGBA PNG image for payload inspection demos."""

    def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        body = chunk_type + data
        crc = zlib.crc32(body) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + body + struct.pack("!I", crc)

    ihdr_data = struct.pack("!IIBBBBB", width, height, 8, 6, 0, 0, 0)
    # Build a crisp cyan/navy NetPulse badge pattern
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)
        for x in range(width):
            border = x < 3 or y < 3 or x >= width - 3 or y >= height - 3
            if border:
                raw_rows.extend((56, 189, 248, 255))
            elif (x // 6 + y // 6) % 2 == 0:
                raw_rows.extend((14, 165, 233, 255))
            else:
                raw_rows.extend((15, 23, 42, 255))
    idat_data = zlib.compress(bytes(raw_rows), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", ihdr_data)
        + png_chunk(b"IDAT", idat_data)
        + png_chunk(b"IEND", b"")
    )


def _build_sample_jpeg(width: int = 640, height: int = 480) -> bytes:
    """Construct a minimal JPEG signature + SOF0 segment for testing."""
    sof0_body = struct.pack("!BHHB", 8, height, width, 3) + b"\x01\x11\x00\x02\x11\x01\x03\x11\x01"
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + b"\xff\xc0" + struct.pack("!H", len(sof0_body) + 2) + sof0_body


def _build_sample_gif(width: int = 320, height: int = 240) -> bytes:
    """Construct a minimal GIF89a header for testing."""
    return b"GIF89a" + struct.pack("<HHBBB", width, height, 0xF7, 0, 0)


def _build_sample_webp(width: int = 800, height: int = 600) -> bytes:
    """Construct a minimal RIFF/WEBP VP8X header for testing."""
    vp8x_payload = struct.pack("<I", 0) + (width - 1).to_bytes(3, "little") + (height - 1).to_bytes(3, "little")
    riff_body = b"WEBP" + b"VP8X" + struct.pack("<I", len(vp8x_payload)) + vp8x_payload
    return b"RIFF" + struct.pack("<I", len(riff_body)) + riff_body


def build_sample_packets(base_time: float | None = None) -> list[Any]:
    """Generate a realistic mix of HTTPS/TLS, DNS, plaintext, image, and burst packets."""
    t0 = (base_time if base_time is not None else time.time()) - 1.2
    packets: list[Any] = []

    def add_pkt(offset_sec: float, pkt: Any) -> None:
        pkt.time = t0 + offset_sec
        packets.append(pkt)

    # 1. Encrypted HTTPS/TLS traffic (ClientHello with SNI + encrypted ApplicationData)
    add_pkt(
        0.05,
        IP(src="192.168.1.25", dst="140.82.121.6")
        / TCP(sport=51234, dport=443, flags="PA")
        / Raw(load=_build_tls_client_hello("api.github.com")),
    )
    add_pkt(
        0.10,
        IP(src="140.82.121.6", dst="192.168.1.25")
        / TCP(sport=443, dport=51234, flags="PA")
        / Raw(load=b"\x17\x03\x03\x00\x20" + (b"\xa7\x4c\x91\x0f" * 8)),
    )

    # 2. DNS Query
    add_pkt(
        0.15,
        IP(src="192.168.1.25", dst="8.8.8.8")
        / UDP(sport=53512, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="netpulse.local")),
    )

    # 3. Unencrypted plaintext HTTP & JSON test payloads
    add_pkt(
        0.20,
        IP(src="192.168.1.30", dst="93.184.216.34")
        / TCP(sport=52001, dport=80, flags="PA")
        / Raw(load=b"GET /status HTTP/1.1\r\nHost: example.com\r\nUser-Agent: NetPulse/2.0\r\n\r\n"),
    )
    add_pkt(
        0.25,
        IP(src="93.184.216.34", dst="192.168.1.30")
        / TCP(sport=8080, dport=52002, flags="PA")
        / Raw(load=b'{"service": "netpulse", "status": "ok", "week": 2}'),
    )

    # 4. Unencrypted test image payloads (PNG, JPEG, GIF, WebP)
    add_pkt(
        0.30,
        IP(src="10.0.0.12", dst="192.168.1.25")
        / TCP(sport=80, dport=54001, flags="PA")
        / Raw(load=_build_sample_png()),
    )
    add_pkt(
        0.35,
        IP(src="10.0.0.12", dst="192.168.1.25")
        / TCP(sport=80, dport=54002, flags="PA")
        / Raw(load=_build_sample_jpeg()),
    )
    add_pkt(
        0.40,
        IP(src="10.0.0.12", dst="192.168.1.25")
        / TCP(sport=80, dport=54003, flags="PA")
        / Raw(load=_build_sample_gif()),
    )
    add_pkt(
        0.45,
        IP(src="10.0.0.12", dst="192.168.1.25")
        / TCP(sport=80, dport=54004, flags="PA")
        / Raw(load=_build_sample_webp()),
    )

    # 5. UDP, ICMP, and Other protocol samples
    add_pkt(
        0.50,
        IP(src="192.168.1.25", dst="192.168.1.1")
        / UDP(sport=60000, dport=123)
        / Raw(load=b"\x1b" + b"\x00" * 47),
    )
    add_pkt(
        0.55,
        IP(src="192.168.1.25", dst="8.8.8.8") / ICMP(type=8, code=0),
    )
    add_pkt(
        0.60,
        IP(src="192.168.1.1", dst="224.0.0.1", proto=2) / Raw(load=b"\x11\x64\xee\x9b\x00\x00\x00\x00"),
    )

    # 6. Simulated rush / burst from a single source IP (20 rapid packets in 0.4s)
    for idx in range(20):
        add_pkt(
            0.70 + idx * 0.02,
            IP(src="198.51.100.77", dst="192.168.1.25")
            / TCP(sport=40000 + idx, dport=80, flags="S"),
        )

    return packets


def run_week2_pipeline(
    packets: list[Any],
    *,
    window_seconds: float = 2.0,
    burst_threshold: int = 15,
) -> tuple[TrafficAnalyzer, RushAnomalyDetector, list[tuple[Any, PayloadInspectionResult]]]:
    """Process a batch of packets through all Week 2 analyzer modules."""
    analyzer = TrafficAnalyzer(window_seconds=5.0, top_n=5)
    detector = RushAnomalyDetector(
        window_seconds=window_seconds,
        burst_threshold=burst_threshold,
        critical_threshold=max(burst_threshold * 2, 35),
    )
    payload_records: list[tuple[Any, PayloadInspectionResult]] = []

    for pkt in packets:
        pkt_ts = float(pkt.time) if hasattr(pkt, "time") else None
        parsed = analyzer.process_packet(pkt, timestamp=pkt_ts)
        detector.inspect_packet(pkt, timestamp=pkt_ts)
        inspection = inspect_packet_payload(pkt, parsed=parsed)
        display_info: Any = parsed
        if display_info is None:
            fields = extract_packet_fields(pkt, timestamp=pkt_ts)
            if fields is not None:
                display_info = {
                    "src_ip": fields[0],
                    "dst_ip": fields[1],
                    "protocol": fields[2],
                }
        payload_records.append((display_info, inspection))

    return analyzer, detector, payload_records


def attempt_live_capture(
    *,
    iface_query: str | None,
    timeout: int,
    count: int,
) -> tuple[list[Any], str]:
    """Attempt a short live capture, returning (packets, status_message)."""
    if sys.platform == "win32" and not is_npcap_installed():
        return [], "Npcap is not installed; falling back to sample packets."
    if sys.platform == "win32" and not is_admin():
        return [], "Administrator privileges not present for live capture; falling back to sample packets."

    interfaces = list_network_interfaces()
    if not interfaces:
        return [], "No capture-capable interfaces found; falling back to sample packets."

    if iface_query:
        selected = find_interface_by_query(interfaces, iface_query)
        if selected is None:
            return [], f"Interface '{iface_query}' not found; falling back to sample packets."
    else:
        selected = detect_active_wifi_interface(interfaces)
        if selected is None:
            return [], "Could not auto-detect an active interface; falling back to sample packets."

    captured: list[Any] = []
    print(
        f"[NetPulse Week 2] Attempting live capture on '{selected.friendly_name}' "
        f"(timeout={timeout}s, max_packets={count})..."
    )

    try:
        captured = list(
            sniff(
                iface=selected.scapy_iface,
                timeout=max(1, timeout),
                count=max(1, count),
                store=True,
            )
        )
    except KeyboardInterrupt:
        return captured, "Live capture interrupted by user."
    except (PermissionError, OSError, RuntimeError, Scapy_Exception) as exc:
        return [], f"Live capture unavailable ({exc}); falling back to sample packets."

    if not captured:
        return [], f"No live packets arrived within {timeout}s; falling back to sample packets."

    return captured, f"Captured {len(captured)} live packet(s) from '{selected.friendly_name}'."


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI options for the Week 2 demo."""
    parser = argparse.ArgumentParser(
        description="NetPulse Week 2 Demo: Stats, Rush/Anomaly Detection, and Payload Inspection."
    )
    parser.add_argument(
        "--iface",
        type=str,
        default=None,
        help="Optional interface name or index for live capture.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=4,
        help="Live capture timeout in seconds before falling back to sample traffic (default: 4).",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=50,
        help="Maximum live packets to capture (default: 50).",
    )
    parser.add_argument(
        "--sample-only",
        action="store_true",
        help="Skip live capture and run directly on built-in sample packets.",
    )
    parser.add_argument(
        "--burst-threshold",
        type=int,
        default=15,
        help="Packet count in the rolling window required to trigger a rush alert (default: 15).",
    )
    parser.add_argument(
        "--window",
        type=float,
        default=2.0,
        help="Rolling anomaly detection window in seconds (default: 2.0).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run the Week 2 demo and print console summaries."""
    args = parse_args(argv)

    if args.sample_only:
        packets = build_sample_packets()
        source_note = f"Sample mode enabled ({len(packets)} synthetic test packets)."
    else:
        packets, source_note = attempt_live_capture(
            iface_query=args.iface,
            timeout=args.timeout,
            count=args.count,
        )
        if not packets:
            print(f"[NetPulse Week 2] {source_note}")
            packets = build_sample_packets()
            source_note = f"Loaded {len(packets)} sample fallback packets."

    print(f"[NetPulse Week 2] Source: {source_note}\n")

    analyzer, detector, payload_records = run_week2_pipeline(
        packets,
        window_seconds=args.window,
        burst_threshold=args.burst_threshold,
    )
    stats = analyzer.get_stats()
    alerts = detector.get_alerts()

    # If live capture returned packets that were all non-IP (e.g. L2/ARP only), fall back cleanly.
    if stats.total_packets == 0 and not args.sample_only:
        print(
            "[NetPulse Week 2] Captured packets contained no analyzable IP traffic; "
            "falling back to sample packets.\n"
        )
        packets = build_sample_packets()
        analyzer, detector, payload_records = run_week2_pipeline(
            packets,
            window_seconds=args.window,
            burst_threshold=args.burst_threshold,
        )
        stats = analyzer.get_stats()
        alerts = detector.get_alerts()

    print(format_stats_summary(stats))
    print()
    print(format_alerts_summary(alerts))
    print()
    print(format_payload_summary(payload_records))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
