"""NetPulse Week 3: FastAPI & WebSocket Backend Server.

Connects Week 1's Scapy live packet sniffer and Week 2's traffic analyzer,
rush/anomaly detector, and payload inspector to a local web dashboard over
REST and WebSocket endpoints.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
from contextlib import asynccontextmanager
import csv
from datetime import datetime, timezone
import html
import io
import json
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any

# Allow running directly as `python backend/week3_server.py` as well as module import.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from fastapi import FastAPI, File, Header, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from scapy.all import AsyncSniffer, ICMP, IP, Raw, TCP, UDP  # type: ignore
from scapy.error import Scapy_Exception  # type: ignore
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6  # type: ignore
import uvicorn

from backend.database import NetPulseDatabase
from backend.tools import (
    analyze_ip_or_subnet,
    check_port_reachability,
    inspect_ssl_certificate,
    lookup_dns_records,
    read_pcap_bytes,
    transform_payload_text,
)
from backend.week1_sniffer import (
    NetworkInterfaceInfo,
    ParsedPacket,
    detect_active_wifi_interface,
    find_interface_by_query,
    is_admin,
    is_npcap_installed,
    list_network_interfaces,
    parse_packet,
)
from backend.week2_analyzer import (
    TrafficAnalyzer,
    classify_ip_scope,
    extract_packet_fields,
    normalize_protocol,
)
from backend.week2_anomaly import AnomalyAlert, RushAnomalyDetector
from backend.week2_demo import _build_sample_png, _build_tls_client_hello, build_sample_packets
from backend.week2_payload import PayloadInspectionResult, inspect_packet_payload


FRONTEND_DIR = _PROJECT_ROOT / "frontend"
MAX_STORED_PACKETS = 2000
MAX_STORED_ALERTS = 500


class StartCaptureRequest(BaseModel):
    """Request body for starting a live packet capture session."""

    iface: str | int | None = Field(default=None, description="Interface index or friendly name.")
    bpf_filter: str = Field(default="", description="Optional BPF capture filter.")
    reset: bool = Field(default=False, description="Clear prior session data before starting.")


class SampleCaptureRequest(BaseModel):
    """Request body for loading Week 2 sample packets into the dashboard."""

    reset: bool = Field(default=True, description="Clear prior session data before replaying samples.")


class DemoTrafficRequest(BaseModel):
    """Request body for injecting controlled classroom demo traffic."""

    burst_count: int = Field(default=20, ge=2, le=200, description="Number of rapid burst packets to trigger an alert.")
    source_ip: str = Field(default="198.51.100.88", description="Source IP used for the controlled demo burst.")
    include_tls: bool = Field(default=False, description="Include sample HTTPS/TLS ClientHello & encrypted payload.")
    include_port_scan: bool = Field(default=False, description="Include rapid multi-port probes to trigger PORT_SCAN detection.")
    reset: bool = Field(default=False, description="Clear existing session data before sending demo packets.")


class SignupRequest(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=5, max_length=120)
    password: str = Field(min_length=6, max_length=128)


class LoginRequest(BaseModel):
    email: str
    password: str


class PlanUpdateRequest(BaseModel):
    plan: str = Field(pattern="^(?i)(free|pro)$")


class SaveSessionRequest(BaseModel):
    title: str = Field(default="", max_length=120)
    mode: str | None = Field(default=None, max_length=40)
    interface_name: str | None = Field(default=None, max_length=120)
    stats: dict[str, Any] | None = None
    alerts: list[dict[str, Any]] | None = None
    packets: list[dict[str, Any]] | None = None


class ExportSnapshotRequest(BaseModel):
    format: str = Field(default="json", pattern="^(?i)(json|csv|html)$")
    status: dict[str, Any] | None = None
    stats: dict[str, Any] | None = None
    alerts: list[dict[str, Any]] | None = None
    packets: list[dict[str, Any]] | None = None


class AgentPacketPayload(BaseModel):
    timestamp: str | None = None
    epoch_time: float | None = None
    src_ip: str
    dst_ip: str
    src_port: str = "-"
    dst_port: str = "-"
    protocol: str = "TCP"
    size_bytes: int = 64
    info: str = ""
    sni: str | None = None
    is_encrypted: bool = False
    headers: dict[str, Any] | None = None
    payload: dict[str, Any] | None = None


class AgentIngestRequest(BaseModel):
    agent_token: str | None = None
    agent_name: str = Field(default="Remote Capture Agent", max_length=80)
    packets: list[AgentPacketPayload] = Field(default_factory=list)


class ToolHostRequest(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)


class ToolQueryRequest(BaseModel):
    query: str = Field(min_length=1, max_length=255)


class ToolTransformRequest(BaseModel):
    text: str = Field(max_length=20000)
    operation: str = Field(min_length=1, max_length=40)


def _extract_header_details(pkt: Any, parsed: ParsedPacket | None, fields: tuple[str, str, str, int, float]) -> dict[str, Any]:
    """Build structured network and transport header metadata for the UI inspector."""
    src_ip, dst_ip, proto, size_bytes, _ = fields
    headers: dict[str, Any] = {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_scope": classify_ip_scope(src_ip),
        "dst_scope": classify_ip_scope(dst_ip),
        "src_port": parsed.src_port if parsed else "-",
        "dst_port": parsed.dst_port if parsed else "-",
        "protocol": proto,
        "size_bytes": size_bytes,
    }

    if hasattr(pkt, "haslayer"):
        if pkt.haslayer(IP):
            ip_layer = pkt[IP]
            headers["ip_version"] = 4
            headers["ttl"] = int(ip_layer.ttl)
            headers["ip_proto_num"] = int(ip_layer.proto)
        elif pkt.haslayer(IPv6):
            ip6_layer = pkt[IPv6]
            headers["ip_version"] = 6
            headers["hop_limit"] = int(ip6_layer.hlim)
            headers["next_header"] = int(ip6_layer.nh)

        if pkt.haslayer(TCP):
            tcp_layer = pkt[TCP]
            headers["transport"] = "TCP"
            headers["tcp_flags"] = str(tcp_layer.flags)
            headers["tcp_seq"] = int(tcp_layer.seq)
            headers["tcp_ack"] = int(tcp_layer.ack)
            headers["tcp_window"] = int(tcp_layer.window)
        elif pkt.haslayer(UDP):
            udp_layer = pkt[UDP]
            headers["transport"] = "UDP"
            headers["udp_len"] = int(udp_layer.len) if udp_layer.len is not None else len(udp_layer)
        elif pkt.haslayer(ICMP):
            icmp_layer = pkt[ICMP]
            headers["transport"] = "ICMP"
            headers["icmp_type"] = int(icmp_layer.type)
            headers["icmp_code"] = int(icmp_layer.code)
        elif pkt.haslayer(ICMPv6EchoRequest) or pkt.haslayer(ICMPv6EchoReply):
            headers["transport"] = "ICMPv6"

    return headers


def _extract_sni(parsed: ParsedPacket | None, payload_result: PayloadInspectionResult) -> str | None:
    """Return SNI hostname if detected by Week 1 parser or Week 2 payload inspector."""
    sni = payload_result.metadata.get("sni")
    if sni:
        return str(sni)
    if parsed and parsed.info.startswith("SNI: "):
        return parsed.info.split(" | ", 1)[0].removeprefix("SNI: ").strip() or None
    return None


def _packet_matches_filters(
    record: dict[str, Any],
    *,
    protocol: str | None = None,
    ip: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    search: str | None = None,
) -> bool:
    """Apply protocol, IP, and text search filters to a stored packet dictionary."""
    if protocol and protocol.strip().lower() not in ("", "all"):
        if record["protocol"].lower() != normalize_protocol(protocol).lower():
            return False

    if ip and ip.strip():
        ip_q = ip.strip().lower()
        if ip_q not in record["src_ip"].lower() and ip_q not in record["dst_ip"].lower():
            return False

    if src_ip and src_ip.strip():
        if src_ip.strip().lower() not in record["src_ip"].lower():
            return False

    if dst_ip and dst_ip.strip():
        if dst_ip.strip().lower() not in record["dst_ip"].lower():
            return False

    if search and search.strip():
        q = search.strip().lower()
        payload = record.get("payload", {})
        searchable = " ".join(
            [
                str(record.get("src_ip", "")),
                str(record.get("dst_ip", "")),
                str(record.get("src_port", "")),
                str(record.get("dst_port", "")),
                str(record.get("protocol", "")),
                str(record.get("info", "")),
                str(record.get("sni") or ""),
                str(payload.get("status", "")),
                str(payload.get("content_type", "")),
                str(payload.get("preview", "")),
            ]
        ).lower()
        if q not in searchable:
            return False

    return True


class WebSocketHub:
    """Manages active WebSocket clients and thread-safe event broadcasting."""

    def __init__(self) -> None:
        self._clients: set[asyncio.Queue[dict[str, Any]]] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Bind the server's asyncio event loop for cross-thread publishing."""
        self._loop = loop

    def register(self) -> asyncio.Queue[dict[str, Any]]:
        """Register a new WebSocket subscriber queue."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=500)
        self._clients.add(queue)
        return queue

    def unregister(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        """Remove a disconnected WebSocket subscriber queue."""
        self._clients.discard(queue)

    @property
    def client_count(self) -> int:
        return len(self._clients)

    def publish_threadsafe(self, event: dict[str, Any]) -> None:
        """Schedule an event broadcast from any thread (including Scapy sniffer threads)."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        loop.call_soon_threadsafe(self._dispatch_on_loop, event)

    def _dispatch_on_loop(self, event: dict[str, Any]) -> None:
        """Enqueue an event to every connected client, dropping oldest if saturated."""
        for queue in list(self._clients):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass


class NetPulseSessionManager:
    """Coordinates live/sample capture, Week 2 analysis, filtering, export, and WS events."""

    def __init__(self, hub: WebSocketHub) -> None:
        self.hub = hub
        self._lock = threading.Lock()
        self.analyzer = TrafficAnalyzer(window_seconds=5.0, top_n=6)
        self.detector = RushAnomalyDetector(
            window_seconds=2.0,
            burst_threshold=15,
            critical_threshold=35,
            cooldown_seconds=4.0,
        )
        self._packets: deque[dict[str, Any]] = deque(maxlen=MAX_STORED_PACKETS)
        self._alerts: deque[dict[str, Any]] = deque(maxlen=MAX_STORED_ALERTS)
        self._next_packet_id = 1
        self._sniffer: AsyncSniffer | None = None
        self._is_capturing = False
        self._mode = "idle"  # "idle" | "live" | "sample"
        self._interface_name: str | None = None
        self._bpf_filter = ""
        self._started_at: str | None = None
        self._last_error: str | None = None
        self._stats_dirty = False

    def _is_cloud_runtime(self) -> tuple[bool, bool]:
        """Return (is_cloud, is_serverless)."""
        is_serverless = bool(os.environ.get("VERCEL"))
        is_cloud = bool(
            is_serverless
            or os.environ.get("RENDER")
            or os.environ.get("RAILWAY_ENVIRONMENT")
            or os.environ.get("NETPULSE_CLOUD_MODE")
        )
        return is_cloud, is_serverless

    def _can_live_capture(self) -> tuple[bool, bool, bool]:
        """Return (can_live, is_admin, npcap_installed)."""
        is_cloud, _ = self._is_cloud_runtime()
        npcap_ok = is_npcap_installed() if sys.platform == "win32" else True
        admin_ok = False if is_cloud else is_admin()
        return (npcap_ok and admin_ok), admin_ok, npcap_ok

    def get_status(self) -> dict[str, Any]:
        """Return capture state and host capture capability flags."""
        is_cloud, is_serverless = self._is_cloud_runtime()
        can_live, admin_ok, npcap_ok = self._can_live_capture()
        with self._lock:
            return {
                "is_capturing": self._is_capturing,
                "mode": self._mode,
                "interface": self._interface_name,
                "bpf_filter": self._bpf_filter,
                "started_at": self._started_at,
                "stored_packets": len(self._packets),
                "stored_alerts": len(self._alerts),
                "ws_clients": self.hub.client_count,
                "can_live_capture": can_live,
                "is_admin": admin_ok,
                "npcap_installed": npcap_ok,
                "is_cloud": is_cloud,
                "is_serverless": is_serverless,
                "last_error": self._last_error,
            }

    def clear_session(self, *, broadcast: bool = True) -> dict[str, Any]:
        """Clear accumulated packets, alerts, and analyzer metrics."""
        with self._lock:
            self.analyzer.reset()
            self.detector.reset()
            self._packets.clear()
            self._alerts.clear()
            self._next_packet_id = 1
            self._last_error = None
            self._stats_dirty = False
            if not self._is_capturing:
                self._mode = "idle"
                self._started_at = None

        snapshot = self.get_snapshot(packet_limit=200, alert_limit=100)
        if broadcast:
            self.hub.publish_threadsafe({"type": "cleared", "data": snapshot})
        return snapshot

    def ingest_packet(self, pkt: Any) -> dict[str, Any] | None:
        """Parse, analyze, inspect, store, and broadcast a single Scapy packet."""
        pkt_ts: float | None = None
        if hasattr(pkt, "time"):
            try:
                pkt_ts = float(pkt.time)
            except (TypeError, ValueError):
                pkt_ts = time.time()

        fields = extract_packet_fields(pkt, timestamp=pkt_ts)
        if fields is None:
            return None

        src_ip, dst_ip, protocol, size_bytes, resolved_ts = fields
        parsed = parse_packet(pkt)
        self.analyzer.process_packet(pkt, timestamp=resolved_ts)
        alert: AnomalyAlert | None = self.detector.inspect_packet(pkt, timestamp=resolved_ts)
        payload_result = inspect_packet_payload(pkt, parsed=parsed, max_preview_chars=160)

        sni = _extract_sni(parsed, payload_result)
        formatted_ts = (
            parsed.timestamp
            if parsed is not None
            else datetime.fromtimestamp(resolved_ts).strftime("%H:%M:%S.%f")[:-3]
        )
        info = parsed.info if parsed is not None else payload_result.preview
        headers = _extract_header_details(pkt, parsed, fields)

        with self._lock:
            pkt_id = self._next_packet_id
            self._next_packet_id += 1
            record: dict[str, Any] = {
                "id": pkt_id,
                "timestamp": formatted_ts,
                "epoch_time": resolved_ts,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": parsed.src_port if parsed else "-",
                "dst_port": parsed.dst_port if parsed else "-",
                "protocol": protocol,
                "raw_protocol": parsed.protocol if parsed else protocol,
                "size_bytes": size_bytes,
                "info": info,
                "sni": sni,
                "is_encrypted": payload_result.is_encrypted or protocol == "HTTPS/TLS",
                "headers": headers,
                "payload": payload_result.to_dict(),
            }
            self._packets.append(record)

            alert_dict: dict[str, Any] | None = None
            if alert is not None:
                alert_dict = alert.to_dict()
                self._alerts.append(alert_dict)

            self._stats_dirty = True

        self.hub.publish_threadsafe({"type": "packet", "data": record})
        if alert_dict is not None:
            self.hub.publish_threadsafe({"type": "alert", "data": alert_dict})

        return record

    def _resolve_interface(self, iface_query: str | int | None) -> NetworkInterfaceInfo:
        """Select requested interface or auto-detect active Wi-Fi/default interface."""
        interfaces = list_network_interfaces()
        if not interfaces:
            raise HTTPException(
                status_code=400,
                detail="No capture-capable network interfaces found. Ensure Npcap is installed.",
            )

        if iface_query is not None and str(iface_query).strip() != "":
            matched = find_interface_by_query(interfaces, str(iface_query))
            if matched is None:
                raise HTTPException(
                    status_code=404,
                    detail=f"Network interface '{iface_query}' was not found.",
                )
            return matched

        recommended = detect_active_wifi_interface(interfaces)
        if recommended is None:
            raise HTTPException(
                status_code=400,
                detail="Could not auto-detect an active network interface.",
            )
        return recommended

    def start_live_capture(
        self,
        *,
        iface_query: str | int | None = None,
        bpf_filter: str = "",
        reset: bool = False,
    ) -> dict[str, Any]:
        """Start background Scapy AsyncSniffer on the selected interface."""
        is_cloud, _ = self._is_cloud_runtime()
        can_live, admin_ok, npcap_ok = self._can_live_capture()
        if not can_live:
            if is_cloud:
                msg = (
                    "Direct NIC capture is disabled on cloud hosts. "
                    "Use 'Send Demo', 'Sample', 'Tools -> PCAP Analyzer', or stream your PC via 'Agent & Plans'."
                )
            else:
                reasons: list[str] = []
                if not npcap_ok:
                    reasons.append("Npcap is not installed (https://npcap.com/)")
                if not admin_ok:
                    reasons.append("Administrator/root privileges are required")
                msg = "; ".join(reasons) + ". Use 'Sample' / 'Send Demo' or relaunch as Administrator."
            with self._lock:
                self._last_error = msg
            raise HTTPException(status_code=403, detail=msg)

        with self._lock:
            if self._is_capturing:
                raise HTTPException(
                    status_code=409,
                    detail=f"Capture is already running on '{self._interface_name}'. Stop it first.",
                )

        selected = self._resolve_interface(iface_query)

        if reset:
            self.clear_session(broadcast=True)

        sniffer_kwargs: dict[str, Any] = {
            "iface": selected.scapy_iface,
            "prn": self.ingest_packet,
            "store": False,
        }
        clean_filter = bpf_filter.strip()
        if clean_filter:
            sniffer_kwargs["filter"] = clean_filter

        sniffer = AsyncSniffer(**sniffer_kwargs)
        try:
            sniffer.start()
        except (PermissionError, OSError, RuntimeError, Scapy_Exception) as exc:
            err_msg = f"Failed to start capture on '{selected.friendly_name}': {exc}"
            with self._lock:
                self._last_error = err_msg
            raise HTTPException(status_code=500, detail=err_msg) from exc

        with self._lock:
            self._sniffer = sniffer
            self._is_capturing = True
            self._mode = "live"
            self._interface_name = selected.friendly_name
            self._bpf_filter = clean_filter
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._last_error = None

        status = self.get_status()
        self.hub.publish_threadsafe({"type": "status", "data": status})
        return status

    def stop_capture(self) -> dict[str, Any]:
        """Stop the active AsyncSniffer cleanly if running."""
        with self._lock:
            sniffer = self._sniffer
            was_capturing = self._is_capturing
            self._sniffer = None
            self._is_capturing = False
            if self._mode == "live":
                self._mode = "idle"

        if sniffer is not None and was_capturing:
            try:
                sniffer.stop()
            except Exception:
                pass

        status = self.get_status()
        self.hub.publish_threadsafe(
            {
                "type": "stats",
                "data": self.get_enriched_stats(),
                "status": status,
            }
        )
        self.hub.publish_threadsafe({"type": "status", "data": status})
        return status

    def load_sample_traffic(self, *, reset: bool = True) -> dict[str, Any]:
        """Replay Week 2 sample packets through the Week 3 dashboard pipeline."""
        with self._lock:
            if self._is_capturing:
                raise HTTPException(
                    status_code=409,
                    detail="Stop live capture before loading sample traffic.",
                )

        if reset:
            self.clear_session(broadcast=True)

        with self._lock:
            self._mode = "sample"
            self._interface_name = "Sample Replay (Week 2 Fixtures)"
            self._bpf_filter = ""
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._last_error = None

        sample_packets = build_sample_packets()
        for pkt in sample_packets:
            self.ingest_packet(pkt)

        stats = self.get_enriched_stats()
        status = self.get_status()
        snapshot = self.get_snapshot(packet_limit=200, alert_limit=100)
        self.hub.publish_threadsafe({"type": "stats", "data": stats, "status": status})
        self.hub.publish_threadsafe({"type": "status", "data": status})
        return {
            "loaded_packets": len(sample_packets),
            "status": status,
            "stats": stats,
            "snapshot": snapshot,
        }

    def load_pcap_packets(self, packets: list[Any], *, filename: str) -> dict[str, Any]:
        """Load packets parsed from an uploaded .pcap/.pcapng file into this workspace."""
        with self._lock:
            if self._is_capturing:
                raise HTTPException(
                    status_code=409,
                    detail="Stop live capture before importing a PCAP file.",
                )

        self.clear_session(broadcast=True)
        with self._lock:
            self._mode = "pcap"
            self._interface_name = f"PCAP: {filename}"
            self._bpf_filter = ""
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._last_error = None

        ingested = 0
        for pkt in packets:
            if self.ingest_packet(pkt) is not None:
                ingested += 1

        stats = self.get_enriched_stats()
        status = self.get_status()
        snapshot = self.get_snapshot(packet_limit=200, alert_limit=100)
        self.hub.publish_threadsafe({"type": "stats", "data": stats, "status": status})
        self.hub.publish_threadsafe({"type": "status", "data": status})
        return {
            "filename": filename,
            "total_in_file": len(packets),
            "ingested_packets": ingested,
            "status": status,
            "stats": stats,
            "snapshot": snapshot,
        }

    def send_demo_traffic(
        self,
        *,
        burst_count: int = 20,
        source_ip: str = "198.51.100.88",
        include_tls: bool = False,
        include_port_scan: bool = False,
        reset: bool = False,
    ) -> dict[str, Any]:
        """Inject controlled text, PNG image, optional TLS, and burst traffic.

        Safe to run alongside an active live capture so instructors can see
        unencrypted payload inspection and rush alerts next to live HTTPS.
        """
        if reset:
            with self._lock:
                if self._is_capturing:
                    raise HTTPException(
                        status_code=409,
                        detail="Cannot reset session while live capture is running.",
                    )
            self.clear_session(broadcast=True)

        now = time.time()
        demo_packets: list[Any] = []

        def add_demo(offset_sec: float, pkt: Any) -> None:
            pkt.time = now + offset_sec
            demo_packets.append(pkt)

        if include_tls:
            add_demo(
                -0.30,
                IP(src="192.168.1.50", dst="140.82.121.6")
                / TCP(sport=55100, dport=443, flags="PA")
                / Raw(load=_build_tls_client_hello("classroom.github.com")),
            )
            add_demo(
                -0.25,
                IP(src="140.82.121.6", dst="192.168.1.50")
                / TCP(sport=443, dport=55100, flags="PA")
                / Raw(load=b"\x17\x03\x03\x00\x20" + (b"\xb2\x9e\x41\x0c" * 8)),
            )

        # Unencrypted plaintext HTTP/text test packet
        add_demo(
            -0.20,
            IP(src="192.168.1.50", dst="93.184.216.34")
            / TCP(sport=55200, dport=80, flags="PA")
            / Raw(
                load=(
                    b"POST /demo HTTP/1.1\r\n"
                    b"Host: netpulse.local\r\n\r\n"
                    b"NetPulse demo plaintext payload"
                )
            ),
        )

        # Unencrypted generated PNG image payload
        add_demo(
            -0.15,
            IP(src="10.0.0.15", dst="192.168.1.50")
            / TCP(sport=80, dport=55201, flags="PA")
            / Raw(load=_build_sample_png(width=64, height=64)),
        )

        # Controlled burst from a single source IP to trigger RushAnomalyDetector
        for idx in range(burst_count):
            add_demo(
                -0.10 + (idx * 0.004),
                IP(src=source_ip, dst="192.168.1.50")
                / UDP(sport=41000 + idx, dport=9999)
                / Raw(load=f"NETPULSE_DEMO_BURST_{idx + 1:03d}".encode("ascii")),
            )

        if include_port_scan:
            scan_ports = (21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 8080)
            for idx, target_port in enumerate(scan_ports):
                add_demo(
                    -0.02 + (idx * 0.002),
                    IP(src="203.0.113.55", dst="192.168.1.50")
                    / TCP(sport=58000 + idx, dport=target_port, flags="S"),
                )

        alerts_before = len(self.detector.get_alerts())
        for pkt in demo_packets:
            self.ingest_packet(pkt)
        alerts_after = len(self.detector.get_alerts())

        stats = self.get_enriched_stats()
        status = self.get_status()
        snapshot = self.get_snapshot(packet_limit=200, alert_limit=100)
        self.hub.publish_threadsafe({"type": "stats", "data": stats, "status": status})
        return {
            "sent_packets": len(demo_packets),
            "alerts_triggered": max(0, alerts_after - alerts_before),
            "status": status,
            "stats": stats,
            "snapshot": snapshot,
        }

    def ingest_agent_packets(
        self,
        packets: list[AgentPacketPayload],
        *,
        agent_name: str = "Remote Capture Agent",
    ) -> dict[str, Any]:
        """Ingest pre-parsed packet telemetry from a remote NetPulse capture agent."""
        with self._lock:
            if not self._is_capturing:
                self._mode = "agent"
                self._interface_name = agent_name
                if self._started_at is None:
                    self._started_at = datetime.now(timezone.utc).isoformat()

        ingested = 0
        alerts_before = len(self.detector.get_alerts())
        for pkt in packets:
            ts = float(pkt.epoch_time if pkt.epoch_time is not None else time.time())
            proto = normalize_protocol(pkt.protocol)
            pkt_dict = {
                "src_ip": pkt.src_ip,
                "dst_ip": pkt.dst_ip,
                "src_port": pkt.src_port,
                "dst_port": pkt.dst_port,
                "protocol": proto,
                "size_bytes": max(0, int(pkt.size_bytes)),
                "timestamp_epoch": ts,
                "info": pkt.info,
                "sni": pkt.sni,
            }
            self.analyzer.process_packet(pkt_dict, timestamp=ts)
            alert = self.detector.inspect_packet(pkt_dict, timestamp=ts)

            payload_data = pkt.payload or {
                "status": "ENCRYPTED" if (pkt.is_encrypted or proto == "HTTPS/TLS") else "EMPTY",
                "content_type": "HTTPS/TLS (Encrypted)" if (pkt.is_encrypted or proto == "HTTPS/TLS") else "none/empty",
                "is_encrypted": bool(pkt.is_encrypted or proto == "HTTPS/TLS"),
                "size_bytes": 0,
                "preview": pkt.info or "Ingested from remote agent.",
                "metadata": {},
            }
            headers = pkt.headers or {
                "src_ip": pkt.src_ip,
                "dst_ip": pkt.dst_ip,
                "src_scope": classify_ip_scope(pkt.src_ip),
                "dst_scope": classify_ip_scope(pkt.dst_ip),
                "src_port": pkt.src_port,
                "dst_port": pkt.dst_port,
                "protocol": proto,
                "size_bytes": max(0, int(pkt.size_bytes)),
                "transport": proto,
            }
            formatted_ts = pkt.timestamp or datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]

            with self._lock:
                pkt_id = self._next_packet_id
                self._next_packet_id += 1
                record: dict[str, Any] = {
                    "id": pkt_id,
                    "timestamp": formatted_ts,
                    "epoch_time": ts,
                    "src_ip": pkt.src_ip,
                    "dst_ip": pkt.dst_ip,
                    "src_port": pkt.src_port,
                    "dst_port": pkt.dst_port,
                    "protocol": proto,
                    "raw_protocol": pkt.protocol,
                    "size_bytes": max(0, int(pkt.size_bytes)),
                    "info": pkt.info,
                    "sni": pkt.sni,
                    "is_encrypted": bool(pkt.is_encrypted or proto == "HTTPS/TLS"),
                    "headers": headers,
                    "payload": payload_data,
                }
                self._packets.append(record)
                alert_dict: dict[str, Any] | None = None
                if alert is not None:
                    alert_dict = alert.to_dict()
                    self._alerts.append(alert_dict)
                self._stats_dirty = True

            self.hub.publish_threadsafe({"type": "packet", "data": record})
            if alert_dict is not None:
                self.hub.publish_threadsafe({"type": "alert", "data": alert_dict})
            ingested += 1

        stats = self.get_enriched_stats()
        status = self.get_status()
        self.hub.publish_threadsafe({"type": "stats", "data": stats, "status": status})
        self.hub.publish_threadsafe({"type": "status", "data": status})
        return {
            "ingested_packets": ingested,
            "alerts_triggered": max(0, len(self.detector.get_alerts()) - alerts_before),
            "status": status,
        }

    def load_saved_session(self, saved: dict[str, Any]) -> dict[str, Any]:
        """Restore a saved SQLite session snapshot into the live dashboard view."""
        with self._lock:
            if self._is_capturing:
                raise HTTPException(
                    status_code=409,
                    detail="Stop live capture before loading a saved session.",
                )

        self.clear_session(broadcast=False)
        saved_packets = saved.get("packets", [])
        for pkt in saved_packets:
            ts = float(pkt.get("epoch_time") or time.time())
            self.analyzer.process_packet(
                {
                    "src_ip": pkt.get("src_ip", ""),
                    "dst_ip": pkt.get("dst_ip", ""),
                    "protocol": pkt.get("protocol", "Other"),
                    "size_bytes": pkt.get("size_bytes", 0),
                    "timestamp_epoch": ts,
                    "info": pkt.get("info", ""),
                    "sni": pkt.get("sni"),
                },
                timestamp=ts,
            )

        with self._lock:
            self._mode = "saved"
            self._interface_name = f"Saved: {saved.get('title', 'Session')}"
            self._started_at = saved.get("created_at")
            for pkt in saved_packets:
                self._packets.append(pkt)
                self._next_packet_id = max(self._next_packet_id, int(pkt.get("id", 0)) + 1)
            for alert in reversed(saved.get("alerts", [])):
                self._alerts.append(alert)

        snapshot = self.get_snapshot(packet_limit=250, alert_limit=100)
        # Preserve original health summary if alerts were saved alongside session
        if saved.get("stats") and saved["stats"].get("security_health"):
            snapshot["stats"]["security_health"] = saved["stats"]["security_health"]
        self.hub.publish_threadsafe({"type": "snapshot", "data": snapshot})
        return snapshot

    def get_packets(
        self,
        *,
        protocol: str | None = None,
        ip: str | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        search: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Return filtered captured packets ordered newest-last or sliced from stored buffer."""
        with self._lock:
            all_packets = list(self._packets)

        matched = [
            pkt
            for pkt in all_packets
            if _packet_matches_filters(
                pkt,
                protocol=protocol,
                ip=ip,
                src_ip=src_ip,
                dst_ip=dst_ip,
                search=search,
            )
        ]
        total_matched = len(matched)
        # Return most recent slice when offset is 0, while preserving chronological order.
        if offset == 0 and total_matched > limit:
            sliced = matched[-limit:]
        else:
            sliced = matched[offset : offset + limit]

        return {
            "total_matched": total_matched,
            "returned": len(sliced),
            "packets": sliced,
        }

    def get_packet_by_id(self, packet_id: int) -> dict[str, Any] | None:
        """Fetch one packet by sequential session ID."""
        with self._lock:
            for pkt in self._packets:
                if pkt["id"] == packet_id:
                    return pkt
        return None

    def get_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent anomaly alerts, newest first."""
        with self._lock:
            items = list(self._alerts)
        items.reverse()
        return items[:limit]

    def get_enriched_stats(self) -> dict[str, Any]:
        """Return analyzer stats enriched with a real-time Security Health Score."""
        stats = self.analyzer.get_stats().to_dict()
        total = int(stats.get("total_packets", 0))
        tls_count = int(stats.get("protocol_breakdown", {}).get("HTTPS/TLS", 0))
        encrypted_pct = round((tls_count / total) * 100.0, 1) if total > 0 else 0.0

        alerts = self.detector.get_alerts()
        critical_count = sum(1 for a in alerts if a.severity == "CRITICAL")
        warning_count = sum(1 for a in alerts if a.severity != "CRITICAL")
        alert_types = sorted({a.alert_type for a in alerts})

        if total == 0:
            stats["security_health"] = {
                "score": 100,
                "grade": "Ready",
                "encrypted_pct": 0.0,
                "summary": "Waiting for packets. Start capture or click Send Demo.",
            }
            return stats

        score = 100 - min(45, critical_count * 15) - min(30, warning_count * 8)
        if encrypted_pct < 25.0 and total >= 5:
            score -= 10
        score = max(10, min(100, int(round(score))))

        if score >= 80:
            grade = "Healthy"
        elif score >= 55:
            grade = "Caution"
        else:
            grade = "Under Threat"

        if alerts:
            types_str = ", ".join(alert_types[:3])
            summary = f"{len(alerts)} alert(s) active ({types_str}); {encrypted_pct:.1f}% encrypted traffic."
        elif encrypted_pct >= 50.0:
            summary = f"Healthy encrypted session ({encrypted_pct:.1f}% HTTPS/TLS) with no anomalies."
        else:
            summary = f"No anomalies detected, though only {encrypted_pct:.1f}% of traffic is encrypted."

        stats["security_health"] = {
            "score": score,
            "grade": grade,
            "encrypted_pct": encrypted_pct,
            "summary": summary,
        }
        return stats

    def get_snapshot(self, *, packet_limit: int = 200, alert_limit: int = 100) -> dict[str, Any]:
        """Build a complete initial state payload for newly connected WebSocket clients."""
        return {
            "status": self.get_status(),
            "stats": self.get_enriched_stats(),
            "packets": self.get_packets(limit=packet_limit)["packets"],
            "alerts": self.get_alerts(limit=alert_limit),
        }

    def flush_periodic_stats(self) -> None:
        """Broadcast periodic stats snapshots when capturing or when stats changed."""
        with self._lock:
            should_send = self._is_capturing or self._stats_dirty
            self._stats_dirty = False
        if should_send and self.hub.client_count > 0:
            self.hub.publish_threadsafe(
                {
                    "type": "stats",
                    "data": self.get_enriched_stats(),
                    "status": self.get_status(),
                }
            )


class WorkspaceRegistry:
    """Maintains isolated NetPulseSessionManager + WebSocketHub instances per user."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._workspaces: dict[str, NetPulseSessionManager] = {}

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Bind asyncio event loop to all existing and future workspace hubs."""
        with self._lock:
            self._loop = loop
            for mgr in self._workspaces.values():
                mgr.hub.set_loop(loop)

    def get(self, owner_key: str) -> NetPulseSessionManager:
        """Return the isolated session manager for a user or guest workspace key."""
        with self._lock:
            mgr = self._workspaces.get(owner_key)
            if mgr is None:
                hub = WebSocketHub()
                if self._loop is not None:
                    hub.set_loop(self._loop)
                mgr = NetPulseSessionManager(hub=hub)
                self._workspaces[owner_key] = mgr
            return mgr

    def all_managers(self) -> list[NetPulseSessionManager]:
        """Return a snapshot list of all active workspace managers."""
        with self._lock:
            return list(self._workspaces.values())


db = NetPulseDatabase()
workspaces = WorkspaceRegistry()
# Default guest workspace shortcut for capability checks / local fallback
session_manager = workspaces.get("guest:default")


AUTH_COOKIE_NAME = "netpulse_token"


def _extract_auth_token(request: Request) -> str | None:
    """Read auth token from Authorization Bearer header or HttpOnly cookie."""
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    cookie_token = request.cookies.get(AUTH_COOKIE_NAME)
    return cookie_token.strip() if cookie_token else None


def _extract_ws_token(websocket: WebSocket) -> str | None:
    """Read auth token from WebSocket headers, cookies, or query string."""
    auth_header = websocket.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    cookie_token = websocket.cookies.get(AUTH_COOKIE_NAME)
    if cookie_token:
        return cookie_token.strip()
    query_token = websocket.query_params.get("token")
    return query_token.strip() if query_token else None


def _get_optional_user(request: Request) -> dict[str, Any] | None:
    return db.get_user_by_token(_extract_auth_token(request))


def _get_request_workspace(request: Request) -> tuple[dict[str, Any] | None, NetPulseSessionManager]:
    """Resolve the caller's isolated workspace (user:<id> or guest:default)."""
    user = _get_optional_user(request)
    owner_key = f"user:{user['id']}" if user is not None else "guest:default"
    return user, workspaces.get(owner_key)


def _require_user(request: Request) -> dict[str, Any]:
    user = _get_optional_user(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required. Please log in.")
    return user


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Manage background stats ticker and clean sniffer shutdown across all workspaces."""
    workspaces.set_loop(asyncio.get_running_loop())
    stop_ticker = asyncio.Event()

    async def stats_ticker() -> None:
        while not stop_ticker.is_set():
            for mgr in workspaces.all_managers():
                mgr.flush_periodic_stats()
            try:
                await asyncio.wait_for(stop_ticker.wait(), timeout=0.5)
            except asyncio.TimeoutError:
                continue

    ticker_task = asyncio.create_task(stats_ticker())
    try:
        yield
    finally:
        stop_ticker.set()
        ticker_task.cancel()
        try:
            await ticker_task
        except asyncio.CancelledError:
            pass
        for mgr in workspaces.all_managers():
            mgr.stop_capture()


app = FastAPI(
    title="NetPulse Week 3 API",
    description="Real-Time Network Packet Sniffer, Traffic Analyzer, Anomaly Detector, and Payload Inspector.",
    version="0.3.0",
    lifespan=lifespan,
)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/", include_in_schema=False)
async def serve_dashboard() -> FileResponse:
    """Serve the Week 3 real-time web dashboard."""
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend dashboard not found.")
    return FileResponse(index_path)


@app.get("/api/health")
async def health_check() -> dict[str, Any]:
    """Health check endpoint."""
    is_cloud, is_serverless = session_manager._is_cloud_runtime()
    return {
        "status": "ok",
        "service": "netpulse",
        "week": 4,
        "database": db.backend_type,
        "is_cloud": is_cloud,
        "is_serverless": is_serverless,
    }


@app.post("/api/auth/signup")
async def api_signup(req: SignupRequest) -> JSONResponse:
    """Register a new commercial NetPulse account and sign the user in."""
    try:
        user = db.create_user(name=req.name, email=req.email, password=req.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    token = db.create_auth_token(user["id"])
    resp = JSONResponse(content={"user": user, "token": token}, status_code=201)
    resp.set_cookie(
        key=AUTH_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=7 * 24 * 3600,
    )
    return resp


@app.post("/api/auth/login")
async def api_login(req: LoginRequest) -> JSONResponse:
    """Authenticate an existing user and issue a session cookie/token."""
    user = db.authenticate_user(email=req.email, password=req.password)
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    token = db.create_auth_token(user["id"])
    resp = JSONResponse(content={"user": user, "token": token})
    resp.set_cookie(
        key=AUTH_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=7 * 24 * 3600,
    )
    return resp


@app.post("/api/auth/logout")
async def api_logout(request: Request) -> JSONResponse:
    """Revoke current session token and clear auth cookie."""
    db.revoke_auth_token(_extract_auth_token(request))
    resp = JSONResponse(content={"logged_out": True})
    resp.delete_cookie(key=AUTH_COOKIE_NAME)
    return resp


@app.get("/api/auth/me")
async def api_auth_me(request: Request) -> dict[str, Any]:
    """Return current logged-in user profile or null when browsing in guest mode."""
    user = _get_optional_user(request)
    return {"authenticated": user is not None, "user": user}


@app.post("/api/auth/upgrade")
async def api_auth_upgrade(req: PlanUpdateRequest, request: Request) -> dict[str, Any]:
    """Switch the authenticated user's commercial plan ('free' or 'pro')."""
    user = _require_user(request)
    updated = db.update_user_plan(user["id"], req.plan)
    return {"user": updated}


@app.post("/api/auth/rotate-token")
async def api_rotate_agent_token(request: Request) -> dict[str, Any]:
    """Regenerate the authenticated user's remote Agent API key."""
    user = _require_user(request)
    updated = db.rotate_agent_token(user["id"])
    return {"user": updated}


@app.get("/api/sessions")
async def api_list_sessions(request: Request) -> dict[str, Any]:
    """List saved capture sessions for the signed-in user (or guest sessions)."""
    user = _get_optional_user(request)
    sessions = db.list_capture_sessions(user_id=user["id"] if user else None)
    return {"sessions": sessions}


@app.post("/api/sessions/save")
async def api_save_session(req: SaveSessionRequest | None, request: Request) -> dict[str, Any]:
    """Persist the current user's workspace capture session into SQLite/Postgres history."""
    user, mgr = _get_request_workspace(request)
    stats = mgr.get_enriched_stats()
    status = mgr.get_status()
    packets = mgr.get_packets(limit=500)["packets"]
    alerts = mgr.get_alerts(limit=100)
    mode = str(status.get("mode", "idle"))
    interface_name = status.get("interface")

    if stats["total_packets"] == 0 and req and req.packets:
        packets = req.packets[-500:]
        alerts = req.alerts or []
        stats = req.stats or {
            "total_packets": len(packets),
            "total_bytes": sum(int(p.get("size_bytes", 0)) for p in packets),
            "security_health": {"score": 100, "grade": "Ready", "encrypted_pct": 0.0},
        }
        mode = req.mode or "sample"
        interface_name = req.interface_name or "Cloud Session"

    if int(stats.get("total_packets", 0)) == 0:
        raise HTTPException(
            status_code=400,
            detail="Capture or load at least 1 packet before saving a session.",
        )

    title = (req.title if req else "") or f"NetPulse Capture ({stats['total_packets']} pkts)"
    saved = db.save_capture_session(
        user_id=user["id"] if user else None,
        title=title,
        mode=mode,
        interface_name=interface_name,
        stats=stats,
        alerts=alerts,
        packets=packets,
    )
    return {"session": saved}


@app.get("/api/sessions/{session_id}")
async def api_get_session(session_id: int, request: Request) -> dict[str, Any]:
    """Retrieve one saved session snapshot."""
    user = _get_optional_user(request)
    saved = db.get_capture_session(session_id, user_id=user["id"] if user else None)
    if saved is None:
        raise HTTPException(status_code=404, detail="Saved session not found.")
    return saved


@app.post("/api/sessions/{session_id}/load")
async def api_load_saved_session(session_id: int, request: Request) -> dict[str, Any]:
    """Load a saved SQLite session back onto the requesting user's live dashboard."""
    user, mgr = _get_request_workspace(request)
    saved = db.get_capture_session(session_id, user_id=user["id"] if user else None)
    if saved is None:
        raise HTTPException(status_code=404, detail="Saved session not found.")
    return mgr.load_saved_session(saved)


@app.delete("/api/sessions/{session_id}")
async def api_delete_saved_session(session_id: int, request: Request) -> dict[str, Any]:
    """Delete a saved session from SQLite history."""
    user = _get_optional_user(request)
    deleted = db.delete_capture_session(session_id, user_id=user["id"] if user else None)
    if not deleted:
        raise HTTPException(status_code=404, detail="Saved session not found.")
    return {"deleted": True, "id": session_id}


@app.post("/api/agent/ingest")
async def api_agent_ingest(
    req: AgentIngestRequest,
    x_agent_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Receive live packet batches streamed by a user's remote NetPulse Agent into their isolated workspace."""
    token = (x_agent_token or req.agent_token or "").strip()
    owner = db.get_user_by_agent_token(token)
    if owner is None:
        raise HTTPException(status_code=401, detail="Invalid or missing Agent Token.")

    owner_mgr = workspaces.get(f"user:{owner['id']}")
    if not req.packets:
        return {"ingested_packets": 0, "alerts_triggered": 0, "owner": owner["email"]}

    res = owner_mgr.ingest_agent_packets(
        req.packets,
        agent_name=f"{req.agent_name} ({owner['name']})",
    )
    res["owner"] = owner["email"]
    return res


@app.get("/api/interfaces")
async def api_list_interfaces(include_all: bool = False) -> dict[str, Any]:
    """List available Windows/host network interfaces and capture capabilities."""
    is_cloud, is_serverless = session_manager._is_cloud_runtime()
    interfaces = list_network_interfaces(include_all=include_all) if not is_serverless else []
    recommended = detect_active_wifi_interface(interfaces) if interfaces else None
    can_live, admin_ok, npcap_ok = session_manager._can_live_capture()

    return {
        "recommended_index": recommended.index if recommended else None,
        "can_live_capture": can_live,
        "is_admin": admin_ok,
        "npcap_installed": npcap_ok,
        "is_cloud": is_cloud,
        "is_serverless": is_serverless,
        "interfaces": [
            {
                "index": iface.index,
                "friendly_name": iface.friendly_name,
                "description": iface.description,
                "ips": list(iface.ips),
                "is_wifi": iface.is_wifi,
                "is_loopback": iface.is_loopback,
                "has_active_ipv4": iface.has_active_ipv4,
                "is_default_route": iface.is_default_route,
                "recommended": bool(recommended and iface.index == recommended.index),
            }
            for iface in interfaces
        ],
    }


@app.get("/api/capture/status")
async def api_capture_status(request: Request) -> dict[str, Any]:
    """Return current packet capture status for the caller's workspace."""
    _, mgr = _get_request_workspace(request)
    return mgr.get_status()


@app.post("/api/capture/start")
async def api_capture_start(req: StartCaptureRequest, request: Request) -> dict[str, Any]:
    """Start live packet capture in the caller's workspace."""
    _, mgr = _get_request_workspace(request)
    for other in workspaces.all_managers():
        if other is not mgr and other.get_status().get("is_capturing"):
            raise HTTPException(
                status_code=409,
                detail="Another live host capture is currently active. Stop it before starting a new local capture.",
            )
    return mgr.start_live_capture(
        iface_query=req.iface,
        bpf_filter=req.bpf_filter,
        reset=req.reset,
    )


@app.post("/api/capture/stop")
async def api_capture_stop(request: Request) -> dict[str, Any]:
    """Stop active live packet capture in the caller's workspace."""
    _, mgr = _get_request_workspace(request)
    return mgr.stop_capture()


@app.post("/api/capture/sample")
async def api_capture_sample(request: Request, req: SampleCaptureRequest | None = None) -> dict[str, Any]:
    """Replay Week 2 sample packets into the caller's workspace."""
    _, mgr = _get_request_workspace(request)
    reset = req.reset if req is not None else True
    return mgr.load_sample_traffic(reset=reset)


@app.post("/api/demo/send")
async def api_send_demo_traffic(request: Request, req: DemoTrafficRequest | None = None) -> dict[str, Any]:
    """Inject controlled demo text, image, and burst packets into the caller's workspace."""
    _, mgr = _get_request_workspace(request)
    opts = req or DemoTrafficRequest()
    return mgr.send_demo_traffic(
        burst_count=opts.burst_count,
        source_ip=opts.source_ip,
        include_tls=opts.include_tls,
        include_port_scan=opts.include_port_scan,
        reset=opts.reset,
    )


@app.post("/api/capture/clear")
async def api_capture_clear(request: Request) -> dict[str, Any]:
    """Clear the caller's workspace packets, stats, and alerts."""
    _, mgr = _get_request_workspace(request)
    return mgr.clear_session(broadcast=True)


@app.get("/api/stats")
async def api_get_stats(request: Request) -> dict[str, Any]:
    """Return rolling traffic analyzer statistics and capture status for the caller's workspace."""
    _, mgr = _get_request_workspace(request)
    return {
        "stats": mgr.get_enriched_stats(),
        "status": mgr.get_status(),
    }


@app.get("/api/alerts")
async def api_get_alerts(request: Request, limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    """Return detected rush/anomaly alerts for the caller's workspace."""
    _, mgr = _get_request_workspace(request)
    alerts = mgr.get_alerts(limit=limit)
    return {"total": len(alerts), "alerts": alerts}


@app.get("/api/packets")
async def api_get_packets(
    request: Request,
    protocol: str | None = Query(default=None),
    ip: str | None = Query(default=None),
    src_ip: str | None = Query(default=None),
    dst_ip: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=MAX_STORED_PACKETS),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Fetch captured packets from the caller's workspace with optional filters."""
    _, mgr = _get_request_workspace(request)
    return mgr.get_packets(
        protocol=protocol,
        ip=ip,
        src_ip=src_ip,
        dst_ip=dst_ip,
        search=search,
        limit=limit,
        offset=offset,
    )


@app.get("/api/packets/{packet_id}")
async def api_get_packet_detail(packet_id: int, request: Request) -> dict[str, Any]:
    """Fetch full headers and payload inspection details for a specific packet ID in the caller's workspace."""
    _, mgr = _get_request_workspace(request)
    packet = mgr.get_packet_by_id(packet_id)
    if packet is None:
        raise HTTPException(status_code=404, detail=f"Packet #{packet_id} not found.")
    return packet


def _render_html_report(
    *,
    status: dict[str, Any],
    stats: dict[str, Any],
    alerts: list[dict[str, Any]],
    packets: list[dict[str, Any]],
) -> str:
    """Build a self-contained printable HTML session audit report."""
    esc = html.escape
    total_pkts = int(stats.get("total_packets", 0))
    total_bytes = int(stats.get("total_bytes", 0))
    breakdown = stats.get("protocol_breakdown", {})
    tls_pkts = int(breakdown.get("HTTPS/TLS", 0))
    tls_pct = (tls_pkts / total_pkts * 100.0) if total_pkts > 0 else 0.0

    proto_rows = "".join(
        f"<tr><td>{esc(proto)}</td><td>{count}</td><td>{(count / max(total_pkts, 1) * 100):.1f}%</td></tr>"
        for proto, count in breakdown.items()
    )
    domain_rows = "".join(
        f"<tr><td>{esc(item['domain'])}</td><td>{item['count']}</td></tr>"
        for item in stats.get("top_domains", [])
    ) or "<tr><td colspan='2'>No TLS SNI or DNS domains observed.</td></tr>"
    src_rows = "".join(
        f"<tr><td>{esc(item['ip'])}</td><td>{esc(item.get('scope', ''))}</td><td>{item['packets']}</td></tr>"
        for item in stats.get("top_source_ips", [])
    ) or "<tr><td colspan='3'>No source IPs recorded.</td></tr>"
    alert_rows = "".join(
        f"<tr><td>{esc(a['timestamp'])}</td><td><strong>{esc(a['severity'])}</strong></td>"
        f"<td>{esc(a['alert_type'])}</td><td>{esc(a['src_ip'])}</td><td>{esc(a['reason'])}</td></tr>"
        for a in alerts[:50]
    ) or "<tr><td colspan='5'>No security or rush alerts triggered.</td></tr>"
    sample_pkts = "".join(
        f"<tr><td>{p['id']}</td><td>{esc(p['timestamp'])}</td>"
        f"<td>{esc(p['src_ip'])}:{esc(str(p['src_port']))}</td>"
        f"<td>{esc(p['dst_ip'])}:{esc(str(p['dst_port']))}</td>"
        f"<td>{esc(p['protocol'])}</td><td>{p['size_bytes']}</td>"
        f"<td>{esc(p.get('payload', {}).get('status', ''))}</td>"
        f"<td>{esc(p['info'])}</td></tr>"
        for p in packets[-60:]
    ) or "<tr><td colspan='8'>No packets in session.</td></tr>"

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    iface_label = esc(str(status.get("interface") or "N/A"))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>NetPulse Session Audit Report</title>
  <style>
    body {{ font-family: Segoe UI, Arial, sans-serif; color: #0f172a; margin: 28px auto; max-width: 1020px; line-height: 1.45; }}
    h1 {{ margin: 0 0 4px; font-size: 24px; }}
    .meta {{ color: #475569; font-size: 13px; margin-bottom: 18px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }}
    .kpi {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }}
    .kpi span {{ display: block; font-size: 12px; color: #64748b; text-transform: uppercase; }}
    .kpi strong {{ font-size: 20px; }}
    .grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 18px; }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 18px; font-size: 12.5px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }}
    th {{ background: #f1f5f9; }}
    h2 {{ font-size: 16px; margin: 16px 0 8px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }}
    @media print {{ .no-print {{ display: none; }} body {{ margin: 12px; }} }}
  </style>
</head>
<body>
  <div style="display:flex;justify-content:space-between;align-items:center;">
    <div>
      <h1>NetPulse Traffic &amp; Security Audit Report</h1>
      <div class="meta">Generated: {generated_at} | Mode: {esc(str(status.get("mode", "idle")))} | Interface: {iface_label}</div>
    </div>
    <button class="no-print" onclick="window.print()" style="padding:8px 14px;cursor:pointer;">Print / Save PDF</button>
  </div>
  <div class="kpis">
    <div class="kpi"><span>Total Packets</span><strong>{total_pkts:,}</strong></div>
    <div class="kpi"><span>Total Bytes</span><strong>{total_bytes:,} B</strong></div>
    <div class="kpi"><span>HTTPS/TLS Share</span><strong>{tls_pct:.1f}% ({tls_pkts:,})</strong></div>
    <div class="kpi"><span>Security Alerts</span><strong>{len(alerts)}</strong></div>
  </div>
  <div class="grid2">
    <div>
      <h2>Protocol Breakdown</h2>
      <table><thead><tr><th>Protocol</th><th>Packets</th><th>Share</th></tr></thead><tbody>{proto_rows}</tbody></table>
    </div>
    <div>
      <h2>Top Observed Domains (SNI / DNS)</h2>
      <table><thead><tr><th>Domain</th><th>Hits</th></tr></thead><tbody>{domain_rows}</tbody></table>
    </div>
  </div>
  <h2>Top Source IPs</h2>
  <table><thead><tr><th>Source IP</th><th>Scope</th><th>Packets</th></tr></thead><tbody>{src_rows}</tbody></table>
  <h2>Detected Alerts ({len(alerts)})</h2>
  <table><thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Source IP</th><th>Reason</th></tr></thead><tbody>{alert_rows}</tbody></table>
  <h2>Recent Captured Packets (up to 60)</h2>
  <table><thead><tr><th>#</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Bytes</th><th>Inspection</th><th>Details</th></tr></thead><tbody>{sample_pkts}</tbody></table>
</body>
</html>"""


def _build_export_response(
    *,
    fmt: str,
    status: dict[str, Any],
    stats: dict[str, Any],
    alerts: list[dict[str, Any]],
    packets: list[dict[str, Any]],
) -> Response:
    """Build CSV, JSON, or printable HTML export response from capture snapshot data."""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if fmt == "html":
        report_html = _render_html_report(
            status=status,
            stats=stats,
            alerts=alerts,
            packets=packets,
        )
        return HTMLResponse(
            content=report_html,
            headers={
                "Content-Disposition": f'inline; filename="netpulse_report_{stamp}.html"'
            },
        )

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "timestamp",
                "src_ip",
                "src_port",
                "dst_ip",
                "dst_port",
                "protocol",
                "size_bytes",
                "sni",
                "is_encrypted",
                "payload_status",
                "payload_content_type",
                "payload_preview",
                "info",
            ]
        )
        for pkt in packets:
            payload = pkt.get("payload", {})
            writer.writerow(
                [
                    pkt["id"],
                    pkt["timestamp"],
                    pkt["src_ip"],
                    pkt["src_port"],
                    pkt["dst_ip"],
                    pkt["dst_port"],
                    pkt["protocol"],
                    pkt["size_bytes"],
                    pkt.get("sni") or "",
                    pkt["is_encrypted"],
                    payload.get("status", ""),
                    payload.get("content_type", ""),
                    payload.get("preview", ""),
                    pkt["info"],
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="netpulse_session_{stamp}.csv"'
            },
        )

    export_payload = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "status": status,
        "stats": stats,
        "alerts": alerts,
        "packet_count": len(packets),
        "packets": packets,
    }
    return JSONResponse(
        content=export_payload,
        headers={
            "Content-Disposition": f'attachment; filename="netpulse_session_{stamp}.json"'
        },
    )


@app.get("/api/export")
async def api_export_session(
    request: Request,
    format: str = Query(default="json", pattern="^(?i)(json|csv|html)$"),
    protocol: str | None = Query(default=None),
    ip: str | None = Query(default=None),
    search: str | None = Query(default=None),
) -> Response:
    """Export the caller's workspace stats, alerts, and packets as CSV, JSON, or printable HTML report."""
    _, mgr = _get_request_workspace(request)
    filtered = mgr.get_packets(
        protocol=protocol,
        ip=ip,
        search=search,
        limit=MAX_STORED_PACKETS,
        offset=0,
    )["packets"]
    return _build_export_response(
        fmt=format.lower(),
        status=mgr.get_status(),
        stats=mgr.get_enriched_stats(),
        alerts=mgr.get_alerts(limit=MAX_STORED_ALERTS),
        packets=filtered,
    )


@app.post("/api/export")
async def api_export_snapshot(req: ExportSnapshotRequest, request: Request) -> Response:
    """Export an explicit snapshot payload (serverless-safe CSV, JSON, or HTML Audit Report)."""
    _, mgr = _get_request_workspace(request)
    packets = req.packets if req.packets is not None else mgr.get_packets(limit=MAX_STORED_PACKETS)["packets"]
    alerts = req.alerts if req.alerts is not None else mgr.get_alerts(limit=MAX_STORED_ALERTS)
    stats = req.stats if req.stats is not None else mgr.get_enriched_stats()
    status = req.status if req.status is not None else mgr.get_status()
    return _build_export_response(
        fmt=req.format.lower(),
        status=status,
        stats=stats,
        alerts=alerts,
        packets=packets,
    )


@app.post("/api/tools/ssl")
async def api_tool_ssl(req: ToolHostRequest) -> dict[str, Any]:
    """Inspect a host's live SSL/TLS certificate and cipher suite."""
    try:
        return await asyncio.to_thread(inspect_ssl_certificate, req.host, req.port)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"TLS inspection failed: {exc}") from exc


@app.post("/api/tools/dns")
async def api_tool_dns(req: ToolQueryRequest) -> dict[str, Any]:
    """Resolve A/AAAA records and reverse PTR hostname."""
    try:
        return await asyncio.to_thread(lookup_dns_records, req.query)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/tools/ip-subnet")
async def api_tool_ip_subnet(req: ToolQueryRequest) -> dict[str, Any]:
    """Analyze an IP address or calculate CIDR subnet boundaries."""
    try:
        return analyze_ip_or_subnet(req.query)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/tools/port-check")
async def api_tool_port_check(req: ToolHostRequest) -> dict[str, Any]:
    """Check TCP reachability and handshake latency for one service port."""
    try:
        return await asyncio.to_thread(check_port_reachability, req.host, req.port)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/tools/transform")
async def api_tool_transform(req: ToolTransformRequest) -> dict[str, Any]:
    """Encode, decode, or hash payload strings (Base64, Hex, URL, SHA-256, MD5)."""
    try:
        return transform_payload_text(req.text, req.operation)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/tools/pcap")
async def api_tool_pcap(
    request: Request,
    file: UploadFile = File(...),
) -> dict[str, Any]:
    """Upload a .pcap/.pcapng file and analyze it inside the caller's workspace."""
    _, mgr = _get_request_workspace(request)
    raw = await file.read()
    if len(raw) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="PCAP file exceeds 5 MB limit.")
    try:
        packets = await asyncio.to_thread(read_pcap_bytes, raw, 1000)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return mgr.load_pcap_packets(packets, filename=file.filename or "upload.pcap")


@app.websocket("/ws")
async def websocket_stream(websocket: WebSocket) -> None:
    """Stream real-time packets, stats, and anomaly alerts scoped to the caller's workspace."""
    await websocket.accept()
    user = db.get_user_by_token(_extract_ws_token(websocket))
    owner_key = f"user:{user['id']}" if user is not None else "guest:default"
    mgr = workspaces.get(owner_key)
    queue = mgr.hub.register()
    try:
        snapshot = mgr.get_snapshot(packet_limit=250, alert_limit=100)
        await websocket.send_json({"type": "snapshot", "data": snapshot})

        async def sender() -> None:
            while True:
                event = await queue.get()
                await websocket.send_json(event)

        async def receiver() -> None:
            while True:
                msg = await websocket.receive_text()
                if msg.strip().lower() == "ping":
                    await websocket.send_json({"type": "pong"})

        send_task = asyncio.create_task(sender())
        recv_task = asyncio.create_task(receiver())
        done, pending = await asyncio.wait(
            {send_task, recv_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        for task in done:
            exc = task.exception()
            if exc is not None and not isinstance(exc, WebSocketDisconnect):
                raise exc
    except WebSocketDisconnect:
        pass
    finally:
        mgr.hub.unregister(queue)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI options for launching the Week 3 local dashboard server."""
    parser = argparse.ArgumentParser(description="NetPulse Week 3 Web Dashboard Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Start the Uvicorn server for NetPulse Week 3."""
    args = parse_args(argv)
    print(f"[NetPulse] Starting Web Dashboard at http://{args.host}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
