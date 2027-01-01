"""NetPulse Week 2: Rush / Anomaly Detector.

Detects high packet bursts, traffic spikes, and potential packet floods from a
source IP within a short rolling time window and emits structured alert events.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
import threading
from typing import Any, Callable

try:
    from scapy.layers.inet import TCP, UDP  # type: ignore
except ImportError:  # pragma: no cover
    TCP = None  # type: ignore
    UDP = None  # type: ignore

try:
    from backend.week1_sniffer import ParsedPacket
    from backend.week2_analyzer import extract_packet_fields
except ImportError:
    from week1_sniffer import ParsedPacket  # type: ignore
    from week2_analyzer import extract_packet_fields  # type: ignore


def _extract_ports(packet: Any) -> tuple[int | None, int | None]:
    """Extract (src_port, dst_port) as integers when available."""
    if isinstance(packet, ParsedPacket):
        sp = int(packet.src_port) if packet.src_port.isdigit() else None
        dp = int(packet.dst_port) if packet.dst_port.isdigit() else None
        return sp, dp
    if isinstance(packet, dict):
        try:
            sp = int(packet["src_port"]) if str(packet.get("src_port", "")).isdigit() else None
        except (TypeError, ValueError):
            sp = None
        try:
            dp = int(packet["dst_port"]) if str(packet.get("dst_port", "")).isdigit() else None
        except (TypeError, ValueError):
            dp = None
        return sp, dp
    if TCP is not None and hasattr(packet, "haslayer"):
        if packet.haslayer(TCP):
            return int(packet[TCP].sport), int(packet[TCP].dport)
        if UDP is not None and packet.haslayer(UDP):
            return int(packet[UDP].sport), int(packet[UDP].dport)
    return None, None


@dataclass(frozen=True)
class AnomalyAlert:
    """Structured alert event emitted when a traffic rush or spike is detected."""

    timestamp: str
    epoch_time: float
    src_ip: str
    packet_count: int
    window_seconds: float
    pps: float
    severity: str
    alert_type: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the alert."""
        return {
            "timestamp": self.timestamp,
            "epoch_time": self.epoch_time,
            "src_ip": self.src_ip,
            "packet_count": self.packet_count,
            "window_seconds": self.window_seconds,
            "pps": round(self.pps, 2),
            "severity": self.severity,
            "alert_type": self.alert_type,
            "reason": self.reason,
        }


class RushAnomalyDetector:
    """Rolling-window burst, flood, and traffic-spike detector per source IP."""

    def __init__(
        self,
        window_seconds: float = 2.0,
        burst_threshold: int = 15,
        critical_threshold: int = 40,
        spike_multiplier: float = 3.0,
        spike_min_packets: int = 10,
        port_scan_threshold: int = 10,
        port_scan_window: float = 5.0,
        dns_flood_threshold: int = 15,
        cooldown_seconds: float = 5.0,
        ignore_ips: set[str] | None = None,
        on_alert: Callable[[AnomalyAlert], None] | None = None,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than 0.")
        if burst_threshold < 2:
            raise ValueError("burst_threshold must be at least 2.")
        if critical_threshold < burst_threshold:
            raise ValueError("critical_threshold must be >= burst_threshold.")
        if spike_multiplier <= 1.0:
            raise ValueError("spike_multiplier must be greater than 1.0.")

        self.window_seconds = float(window_seconds)
        self.burst_threshold = int(burst_threshold)
        self.critical_threshold = int(critical_threshold)
        self.spike_multiplier = float(spike_multiplier)
        self.spike_min_packets = int(spike_min_packets)
        self.port_scan_threshold = int(port_scan_threshold)
        self.port_scan_window = float(port_scan_window)
        self.dns_flood_threshold = int(dns_flood_threshold)
        self.cooldown_seconds = float(cooldown_seconds)
        self.ignore_ips = set(ignore_ips or ())
        self.on_alert = on_alert

        self._lock = threading.Lock()
        self._ip_windows: dict[str, deque[float]] = defaultdict(deque)
        self._ip_port_windows: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._ip_dns_windows: dict[str, deque[float]] = defaultdict(deque)
        # Stores completed [bucket_id -> packet_count] history per source IP for spike baselines.
        self._ip_bucket_history: dict[str, deque[tuple[int, int]]] = defaultdict(
            lambda: deque(maxlen=10)
        )
        self._active_bucket: dict[str, tuple[int, int]] = {}
        # Maps (src_ip, category) -> (last_alert_epoch, last_severity)
        self._last_alert_state: dict[tuple[str, str], tuple[float, str]] = {}
        self._alerts: list[AnomalyAlert] = []

    def _update_bucket_baseline_locked(self, src_ip: str, ts: float) -> float | None:
        """Roll per-IP fixed buckets and return the historical average if available."""
        bucket_id = int(ts // self.window_seconds)
        prev = self._active_bucket.get(src_ip)
        if prev is None:
            self._active_bucket[src_ip] = (bucket_id, 1)
        elif prev[0] == bucket_id:
            self._active_bucket[src_ip] = (bucket_id, prev[1] + 1)
        else:
            self._ip_bucket_history[src_ip].append(prev)
            self._active_bucket[src_ip] = (bucket_id, 1)

        history = self._ip_bucket_history[src_ip]
        if len(history) < 2:
            return None
        return sum(count for _, count in history) / len(history)

    def _should_emit_locked(
        self,
        src_ip: str,
        category: str,
        ts: float,
        severity: str,
    ) -> bool:
        """Enforce per-IP+category alert cooldown unless severity escalates to CRITICAL."""
        key = (src_ip, category)
        last_state = self._last_alert_state.get(key)
        if last_state is None:
            return True
        last_ts, last_severity = last_state
        if severity == "CRITICAL" and last_severity != "CRITICAL":
            return True
        return (ts - last_ts) >= self.cooldown_seconds

    def _record_alert_locked(
        self,
        *,
        src_ip: str,
        category: str,
        ts: float,
        packet_count: int,
        window_seconds: float,
        severity: str,
        alert_type: str,
        reason: str,
    ) -> AnomalyAlert:
        """Construct, record, and return an AnomalyAlert."""
        formatted_ts = datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]
        alert = AnomalyAlert(
            timestamp=formatted_ts,
            epoch_time=ts,
            src_ip=src_ip,
            packet_count=packet_count,
            window_seconds=window_seconds,
            pps=packet_count / window_seconds,
            severity=severity,
            alert_type=alert_type,
            reason=reason,
        )
        self._last_alert_state[(src_ip, category)] = (ts, severity)
        self._alerts.append(alert)
        return alert

    def inspect_packet(
        self,
        packet: Any,
        timestamp: float | None = None,
    ) -> AnomalyAlert | None:
        """Analyze one packet for volume bursts, spikes, port scans, or DNS floods."""
        extracted = extract_packet_fields(packet, timestamp=timestamp)
        if extracted is None:
            return None

        src_ip, _, protocol, _, ts = extracted
        if src_ip in self.ignore_ips:
            return None

        src_port, dst_port = _extract_ports(packet)
        emitted_alerts: list[AnomalyAlert] = []

        with self._lock:
            window = self._ip_windows[src_ip]
            window.append(ts)
            cutoff = ts - self.window_seconds
            while window and window[0] < cutoff:
                window.popleft()

            packet_count = len(window)
            pps = packet_count / self.window_seconds
            baseline_avg = self._update_bucket_baseline_locked(src_ip, ts)

            severity: str | None = None
            alert_type: str | None = None
            reason: str | None = None

            if packet_count >= self.critical_threshold:
                severity = "CRITICAL"
                alert_type = "PACKET_FLOOD"
                reason = (
                    f"Source {src_ip} sent {packet_count} packets in "
                    f"{self.window_seconds:.1f}s ({pps:.1f} pkt/s), exceeding "
                    f"critical flood threshold ({self.critical_threshold} pkts)."
                )
            elif packet_count >= self.burst_threshold:
                severity = "WARNING"
                alert_type = "TRAFFIC_BURST"
                reason = (
                    f"Source {src_ip} sent {packet_count} packets in "
                    f"{self.window_seconds:.1f}s ({pps:.1f} pkt/s), exceeding "
                    f"burst threshold ({self.burst_threshold} pkts)."
                )
            elif (
                baseline_avg is not None
                and baseline_avg >= 1.0
                and packet_count >= self.spike_min_packets
                and packet_count >= baseline_avg * self.spike_multiplier
            ):
                severity = "WARNING"
                alert_type = "TRAFFIC_SPIKE"
                ratio = packet_count / baseline_avg
                reason = (
                    f"Source {src_ip} spiked to {packet_count} packets in "
                    f"{self.window_seconds:.1f}s ({ratio:.1f}x baseline of "
                    f"{baseline_avg:.1f} pkts/window)."
                )

            if severity and alert_type and reason and self._should_emit_locked(src_ip, "VOLUME", ts, severity):
                emitted_alerts.append(
                    self._record_alert_locked(
                        src_ip=src_ip,
                        category="VOLUME",
                        ts=ts,
                        packet_count=packet_count,
                        window_seconds=self.window_seconds,
                        severity=severity,
                        alert_type=alert_type,
                        reason=reason,
                    )
                )

            # Port Scan detection: ignore server responses from well-known ports to ephemeral ports.
            if (
                dst_port is not None
                and dst_port < 49152
                and src_port not in (80, 443, 53)
            ):
                port_win = self._ip_port_windows[src_ip]
                port_win.append((ts, dst_port))
                scan_cutoff = ts - self.port_scan_window
                while port_win and port_win[0][0] < scan_cutoff:
                    port_win.popleft()

                distinct_ports = len({p for _, p in port_win})
                if distinct_ports >= self.port_scan_threshold:
                    scan_sev = "CRITICAL" if distinct_ports >= self.port_scan_threshold * 2 else "WARNING"
                    if self._should_emit_locked(src_ip, "PORT_SCAN", ts, scan_sev):
                        emitted_alerts.append(
                            self._record_alert_locked(
                                src_ip=src_ip,
                                category="PORT_SCAN",
                                ts=ts,
                                packet_count=distinct_ports,
                                window_seconds=self.port_scan_window,
                                severity=scan_sev,
                                alert_type="PORT_SCAN",
                                reason=(
                                    f"Source {src_ip} probed {distinct_ports} distinct destination "
                                    f"ports in {self.port_scan_window:.1f}s (potential port scan)."
                                ),
                            )
                        )

            # DNS Query Flood detection
            if protocol == "DNS":
                dns_win = self._ip_dns_windows[src_ip]
                dns_win.append(ts)
                while dns_win and dns_win[0] < cutoff:
                    dns_win.popleft()
                dns_count = len(dns_win)
                if dns_count >= self.dns_flood_threshold and self._should_emit_locked(
                    src_ip, "DNS_FLOOD", ts, "WARNING"
                ):
                    emitted_alerts.append(
                        self._record_alert_locked(
                            src_ip=src_ip,
                            category="DNS_FLOOD",
                            ts=ts,
                            packet_count=dns_count,
                            window_seconds=self.window_seconds,
                            severity="WARNING",
                            alert_type="DNS_FLOOD",
                            reason=(
                                f"Source {src_ip} generated {dns_count} DNS packets in "
                                f"{self.window_seconds:.1f}s (unusual DNS burst)."
                            ),
                        )
                    )

        if self.on_alert is not None:
            for alert in emitted_alerts:
                self.on_alert(alert)

        return emitted_alerts[0] if emitted_alerts else None

    def get_alerts(self) -> list[AnomalyAlert]:
        """Return a snapshot list of all emitted anomaly alerts."""
        with self._lock:
            return list(self._alerts)

    def reset(self) -> None:
        """Clear rolling windows, baselines, and recorded alerts."""
        with self._lock:
            self._ip_windows.clear()
            self._ip_port_windows.clear()
            self._ip_dns_windows.clear()
            self._ip_bucket_history.clear()
            self._active_bucket.clear()
            self._last_alert_state.clear()
            self._alerts.clear()


def format_alerts_summary(alerts: list[AnomalyAlert]) -> str:
    """Render a clean multi-line console summary of detected anomaly alerts."""
    lines = [
        "=" * 78,
        "WEEK 2: RUSH / ANOMALY DETECTOR ALERTS",
        "=" * 78,
        f"Total Alerts Emitted: {len(alerts)}",
    ]

    if not alerts:
        lines.append("  No traffic bursts or anomaly rushes detected.")
    else:
        lines.append("")
        for idx, alert in enumerate(alerts, start=1):
            lines.append(
                f"  [{idx}] [{alert.severity}] {alert.alert_type} @ {alert.timestamp}"
            )
            lines.append(
                f"      Source IP : {alert.src_ip} | "
                f"Window Count: {alert.packet_count} pkts / {alert.window_seconds:.1f}s "
                f"({alert.pps:.1f} pkt/s)"
            )
            lines.append(f"      Reason    : {alert.reason}")

    lines.append("=" * 78)
    return "\n".join(lines)
