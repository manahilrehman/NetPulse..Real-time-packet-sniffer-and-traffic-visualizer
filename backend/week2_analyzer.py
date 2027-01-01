"""NetPulse Week 2: Traffic Analyzer & Rolling Statistics.

Aggregates per-packet telemetry on top of Week 1's packet parser without
modifying Week 1. Tracks total packets/bytes, protocol breakdown, top
source/destination IPs, and rolling packets-per-second (PPS) / byte rates.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
import ipaddress
import threading
import time
from typing import Any, Mapping

try:
    from scapy.layers.inet import IP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
except ImportError:  # pragma: no cover - Scapy is verified in week1_sniffer
    IP = None  # type: ignore
    IPv6 = None  # type: ignore

try:
    from backend.week1_sniffer import ParsedPacket, parse_packet
except ImportError:
    from week1_sniffer import ParsedPacket, parse_packet  # type: ignore


PROTOCOL_CATEGORIES: tuple[str, ...] = (
    "HTTPS/TLS",
    "TCP",
    "UDP",
    "DNS",
    "ICMP",
    "Other",
)

_PROTOCOL_ALIASES: dict[str, str] = {
    "https/tls": "HTTPS/TLS",
    "https": "HTTPS/TLS",
    "tls": "HTTPS/TLS",
    "tcp": "TCP",
    "udp": "UDP",
    "dns": "DNS",
    "icmp": "ICMP",
    "icmpv6": "ICMP",
    "other": "Other",
}


def normalize_protocol(protocol: str | None) -> str:
    """Map raw protocol labels into the canonical Week 2 breakdown buckets."""
    if not protocol:
        return "Other"
    return _PROTOCOL_ALIASES.get(protocol.strip().lower(), "Other")


def classify_ip_scope(ip_str: str) -> str:
    """Classify an IP address as Loopback, LAN / Private, Multicast, or Public."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return "Unknown"
    if addr.is_loopback:
        return "Loopback"
    if addr.is_multicast:
        return "Multicast"
    if addr.is_link_local:
        return "Link-Local"
    if addr.is_private:
        return "LAN / Private"
    if addr.is_global:
        return "Public"
    return "Reserved"


def extract_domain_from_info(info: str | None) -> str | None:
    """Extract a hostname from Week 1 TLS SNI or DNS Query summary strings."""
    if not info:
        return None
    if info.startswith("SNI: "):
        domain = info.split(" | ", 1)[0].removeprefix("SNI: ").strip().rstrip(".")
        return domain or None
    if info.startswith("Query: "):
        domain = info.removeprefix("Query: ").strip().rstrip(".")
        return domain or None
    return None


@dataclass(frozen=True)
class TrafficStats:
    """Point-in-time snapshot of network traffic statistics."""

    total_packets: int
    total_bytes: int
    protocol_breakdown: dict[str, int]
    top_source_ips: list[tuple[str, int]]
    top_destination_ips: list[tuple[str, int]]
    rolling_window_seconds: float
    rolling_window_packets: int
    rolling_window_bytes: int
    rolling_pps: float
    rolling_bytes_per_sec: float
    elapsed_seconds: float
    top_domains: list[tuple[str, int]] = field(default_factory=list)
    top_conversations: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "protocol_breakdown": dict(self.protocol_breakdown),
            "top_source_ips": [
                {"ip": ip, "packets": count, "scope": classify_ip_scope(ip)}
                for ip, count in self.top_source_ips
            ],
            "top_destination_ips": [
                {"ip": ip, "packets": count, "scope": classify_ip_scope(ip)}
                for ip, count in self.top_destination_ips
            ],
            "top_domains": [
                {"domain": domain, "count": count} for domain, count in self.top_domains
            ],
            "top_conversations": list(self.top_conversations),
            "rolling_window_seconds": self.rolling_window_seconds,
            "rolling_window_packets": self.rolling_window_packets,
            "rolling_window_bytes": self.rolling_window_bytes,
            "rolling_pps": round(self.rolling_pps, 2),
            "rolling_bytes_per_sec": round(self.rolling_bytes_per_sec, 2),
            "elapsed_seconds": round(self.elapsed_seconds, 2),
        }


def extract_packet_fields(
    packet: Any,
    timestamp: float | None = None,
) -> tuple[str, str, str, int, float] | None:
    """Normalize a ParsedPacket, Scapy packet, or dict into (src, dst, proto, size, ts)."""
    ts = timestamp

    if isinstance(packet, ParsedPacket):
        return (
            packet.src_ip,
            packet.dst_ip,
            normalize_protocol(packet.protocol),
            max(0, int(packet.size_bytes)),
            float(ts if ts is not None else time.time()),
        )

    if isinstance(packet, Mapping):
        src_ip = str(packet.get("src_ip") or "").strip()
        dst_ip = str(packet.get("dst_ip") or "").strip()
        if not src_ip or not dst_ip:
            return None
        proto = normalize_protocol(str(packet.get("protocol") or "Other"))
        size_bytes = max(0, int(packet.get("size_bytes") or 0))
        pkt_ts = ts if ts is not None else packet.get("timestamp_epoch", time.time())
        return src_ip, dst_ip, proto, size_bytes, float(pkt_ts)

    # Scapy packet path: reuse Week 1's parser first.
    if ts is None and hasattr(packet, "time"):
        try:
            ts = float(packet.time)
        except (TypeError, ValueError):
            ts = time.time()
    elif ts is None:
        ts = time.time()

    parsed = parse_packet(packet)
    if parsed is not None:
        return (
            parsed.src_ip,
            parsed.dst_ip,
            normalize_protocol(parsed.protocol),
            max(0, int(parsed.size_bytes)),
            float(ts),
        )

    # Fallback for IP/IPv6 packets using other transport protocols (e.g., IGMP, GRE).
    if IP is not None and hasattr(packet, "haslayer"):
        if packet.haslayer(IP):
            layer = packet[IP]
            return str(layer.src), str(layer.dst), "Other", len(packet), float(ts)
        if IPv6 is not None and packet.haslayer(IPv6):
            layer = packet[IPv6]
            return str(layer.src), str(layer.dst), "Other", len(packet), float(ts)

    return None


class TrafficAnalyzer:
    """Thread-safe analyzer that maintains live packet counters and rolling rates."""

    def __init__(self, window_seconds: float = 5.0, top_n: int = 5) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than 0.")
        if top_n <= 0:
            raise ValueError("top_n must be greater than 0.")

        self.window_seconds = float(window_seconds)
        self.top_n = int(top_n)

        self._lock = threading.Lock()
        self._total_packets = 0
        self._total_bytes = 0
        self._protocol_counts: dict[str, int] = {
            proto: 0 for proto in PROTOCOL_CATEGORIES
        }
        self._src_ip_counts: Counter[str] = Counter()
        self._dst_ip_counts: Counter[str] = Counter()
        self._domain_counts: Counter[str] = Counter()
        self._conversations: dict[tuple[str, str], dict[str, Any]] = {}
        self._rolling_events: deque[tuple[float, int]] = deque()
        self._first_ts: float | None = None
        self._latest_ts: float | None = None

    def _prune_window_locked(self, reference_ts: float) -> None:
        """Evict rolling events older than window_seconds relative to reference_ts."""
        cutoff = reference_ts - self.window_seconds
        while self._rolling_events and self._rolling_events[0][0] < cutoff:
            self._rolling_events.popleft()

    def process_packet(
        self,
        packet: Any,
        timestamp: float | None = None,
    ) -> ParsedPacket | None:
        """Ingest one packet and update all counters and rolling rate metrics.

        Returns the ParsedPacket if Week 1's parser recognizes it, else None.
        """
        extracted = extract_packet_fields(packet, timestamp=timestamp)
        if extracted is None:
            return None

        src_ip, dst_ip, protocol, size_bytes, ts = extracted

        parsed: ParsedPacket | None = None
        if isinstance(packet, ParsedPacket):
            parsed = packet
        elif hasattr(packet, "haslayer"):
            parsed = parse_packet(packet)

        domain: str | None = None
        if parsed is not None:
            domain = extract_domain_from_info(parsed.info)
        elif isinstance(packet, Mapping):
            domain = extract_domain_from_info(str(packet.get("info") or "")) or (
                str(packet.get("sni") or "").strip() or None
            )

        with self._lock:
            self._total_packets += 1
            self._total_bytes += size_bytes
            self._protocol_counts[protocol] = self._protocol_counts.get(protocol, 0) + 1
            self._src_ip_counts[src_ip] += 1
            self._dst_ip_counts[dst_ip] += 1
            if domain:
                self._domain_counts[domain] += 1

            pair = (src_ip, dst_ip) if src_ip <= dst_ip else (dst_ip, src_ip)
            conv = self._conversations.get(pair)
            if conv is None:
                conv = {
                    "endpoint_a": pair[0],
                    "endpoint_b": pair[1],
                    "packets": 0,
                    "bytes": 0,
                    "protocols": set(),
                    "domain": None,
                    "encrypted": False,
                }
                self._conversations[pair] = conv
            conv["packets"] += 1
            conv["bytes"] += size_bytes
            conv["protocols"].add(protocol)
            if protocol == "HTTPS/TLS":
                conv["encrypted"] = True
            if domain and not conv["domain"]:
                conv["domain"] = domain

            if self._first_ts is None or ts < self._first_ts:
                self._first_ts = ts
            if self._latest_ts is None or ts > self._latest_ts:
                self._latest_ts = ts

            self._rolling_events.append((ts, size_bytes))
            self._prune_window_locked(self._latest_ts)

        return parsed

    def get_stats(self, now: float | None = None, top_n: int | None = None) -> TrafficStats:
        """Compute and return a thread-safe TrafficStats snapshot."""
        limit = self.top_n if top_n is None else max(1, int(top_n))

        with self._lock:
            ref_ts = float(now) if now is not None else time.time()
            if self._latest_ts is not None and now is None:
                # Keep recent packet window intact if packet timestamps are slightly ahead of wall clock.
                ref_ts = max(ref_ts, self._latest_ts)

            self._prune_window_locked(ref_ts)

            window_packets = len(self._rolling_events)
            window_bytes = sum(size for _, size in self._rolling_events)
            rolling_pps = window_packets / self.window_seconds
            rolling_bps = window_bytes / self.window_seconds

            if self._first_ts is not None and self._latest_ts is not None:
                elapsed = max(0.0, self._latest_ts - self._first_ts)
            else:
                elapsed = 0.0

            sorted_convs = sorted(
                self._conversations.values(),
                key=lambda item: item["packets"],
                reverse=True,
            )[:limit]
            top_convs = [
                {
                    "endpoint_a": c["endpoint_a"],
                    "endpoint_b": c["endpoint_b"],
                    "scope_a": classify_ip_scope(c["endpoint_a"]),
                    "scope_b": classify_ip_scope(c["endpoint_b"]),
                    "packets": c["packets"],
                    "bytes": c["bytes"],
                    "protocols": sorted(c["protocols"]),
                    "domain": c["domain"],
                    "encrypted": c["encrypted"],
                }
                for c in sorted_convs
            ]

            return TrafficStats(
                total_packets=self._total_packets,
                total_bytes=self._total_bytes,
                protocol_breakdown=dict(self._protocol_counts),
                top_source_ips=self._src_ip_counts.most_common(limit),
                top_destination_ips=self._dst_ip_counts.most_common(limit),
                top_domains=self._domain_counts.most_common(limit),
                top_conversations=top_convs,
                rolling_window_seconds=self.window_seconds,
                rolling_window_packets=window_packets,
                rolling_window_bytes=window_bytes,
                rolling_pps=rolling_pps,
                rolling_bytes_per_sec=rolling_bps,
                elapsed_seconds=elapsed,
            )

    def reset(self) -> None:
        """Clear all accumulated statistics."""
        with self._lock:
            self._total_packets = 0
            self._total_bytes = 0
            self._protocol_counts = {proto: 0 for proto in PROTOCOL_CATEGORIES}
            self._src_ip_counts.clear()
            self._dst_ip_counts.clear()
            self._domain_counts.clear()
            self._conversations.clear()
            self._rolling_events.clear()
            self._first_ts = None
            self._latest_ts = None


def format_stats_summary(stats: TrafficStats) -> str:
    """Render a clean multi-line console summary of TrafficStats."""
    lines = [
        "=" * 78,
        "WEEK 2: TRAFFIC ANALYZER & STATS",
        "=" * 78,
        (
            f"Total Packets : {stats.total_packets:,} | "
            f"Total Bytes: {stats.total_bytes:,} B "
            f"({stats.total_bytes / 1024:.2f} KB)"
        ),
        (
            f"Rolling Rate  : {stats.rolling_pps:.2f} pkt/s | "
            f"{stats.rolling_bytes_per_sec:.1f} B/s "
            f"({stats.rolling_bytes_per_sec * 8 / 1000:.2f} kbps) "
            f"[window={stats.rolling_window_seconds:.1f}s, "
            f"in-window={stats.rolling_window_packets}]"
        ),
        "",
        "Protocol Breakdown:",
    ]

    total = max(stats.total_packets, 1)
    for proto in PROTOCOL_CATEGORIES:
        count = stats.protocol_breakdown.get(proto, 0)
        pct = (count / total) * 100.0 if stats.total_packets > 0 else 0.0
        bar_len = int(round(pct / 5))
        bar = "#" * bar_len
        lines.append(f"  {proto:<12} {count:>6} ({pct:5.1f}%)  {bar}")

    lines.append("")
    lines.append("Top Source IPs:")
    if stats.top_source_ips:
        for idx, (ip, count) in enumerate(stats.top_source_ips, start=1):
            unit = "pkt" if count == 1 else "pkts"
            lines.append(f"  {idx}. {ip:<39} {count:>6} {unit}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("Top Destination IPs:")
    if stats.top_destination_ips:
        for idx, (ip, count) in enumerate(stats.top_destination_ips, start=1):
            unit = "pkt" if count == 1 else "pkts"
            lines.append(f"  {idx}. {ip:<39} {count:>6} {unit}")
    else:
        lines.append("  (none)")

    lines.append("=" * 78)
    return "\n".join(lines)
