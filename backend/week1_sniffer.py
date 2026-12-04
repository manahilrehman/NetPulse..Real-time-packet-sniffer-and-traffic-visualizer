"""NetPulse Week 1: Real-Time Windows Packet Sniffer with HTTPS/TLS SNI Inspection.

Captures live network packets using Scapy + Npcap, classifies common protocols
(HTTPS/TLS, TCP, UDP, DNS, ICMP), extracts TLS ClientHello SNI hostnames when
present, and prints formatted console rows.
"""

from __future__ import annotations

import utils.net
import utils.clients
import utils.http_session
import utils.transport
import utils.session
import argparse
import ctypes
from dataclasses import dataclass
from datetime import datetime
import ipaddress
import os
from pathlib import Path
import struct
import sys
from typing import Any

try:
    from scapy.all import DNS, ICMP, IP, TCP, UDP, conf, sniff  # type: ignore
    from scapy.error import Scapy_Exception  # type: ignore
    from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6  # type: ignore
except ImportError as exc:
    print(
        "[ERROR] Scapy is not installed in the active Python environment.\n"
        "Run: pip install -r requirements.txt",
        file=sys.stderr,
    )
    raise SystemExit(1) from exc

if sys.platform == "win32":
    try:
        from scapy.arch.windows import get_windows_if_list  # type: ignore
    except ImportError:
        get_windows_if_list = None
else:
    get_windows_if_list = None


WIFI_KEYWORDS = ("wi-fi", "wifi", "wlan", "wireless", "802.11")
LOOPBACK_KEYWORDS = ("loopback", "npcap loopback")
FILTER_ADAPTER_SUFFIXES = (
    "-wfp ",
    "-npcap packet driver",
    "-qos packet scheduler",
    "-virtual wifi filter",
    "-native wifi filter",
)
NOISY_ADAPTER_KEYWORDS = (
    "wan miniport",
    "kernel debug",
    "teredo",
    "6to4 adapter",
    "ip-https",
    "vswitch (",
)
TLS_VERSIONS = {0x0300, 0x0301, 0x0302, 0x0303, 0x0304}


@dataclass(frozen=True)
class NetworkInterfaceInfo:
    """Normalized representation of a capture-capable network interface."""

    index: int
    friendly_name: str
    description: str
    scapy_iface: Any
    ips: tuple[str, ...]
    is_wifi: bool
    is_loopback: bool
    has_active_ipv4: bool
    is_default_route: bool


@dataclass(frozen=True)
class ParsedPacket:
    """Structured fields extracted from a captured IP/IPv6 packet."""

    timestamp: str
    src_ip: str
    dst_ip: str
    src_port: str
    dst_port: str
    protocol: str
    size_bytes: int
    info: str


def is_admin() -> bool:
    """Return True if the current Windows process has Administrator privileges."""
    if sys.platform != "win32":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_npcap_installed() -> bool:
    """Check whether Npcap (or WinPcap-compatible DLLs) appears installed on Windows."""
    if sys.platform != "win32":
        return True

    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidate_paths = [
        system_root / "System32" / "Npcap" / "wpcap.dll",
        system_root / "System32" / "Npcap" / "Packet.dll",
        system_root / "System32" / "wpcap.dll",
    ]
    if any(path.exists() for path in candidate_paths):
        return True

    # Fallback: check whether Scapy enabled pcap capture backend.
    return bool(getattr(conf, "use_pcap", False) or getattr(conf, "use_npcap", False))


def _is_usable_ipv4(ip_str: str) -> bool:
    """Return True for non-loopback, non-link-local IPv4 addresses."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        addr.version == 4
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_unspecified
    )


def _get_default_route_iface_name() -> str | None:
    """Inspect Scapy's routing table for the default 0.0.0.0 route interface without warnings."""
    try:
        for net, mask, _, iface, _, _ in getattr(conf.route, "routes", []):
            if net == 0 and mask == 0 and iface:
                return str(iface)
    except Exception:
        pass
    return None


def _is_noisy_virtual_filter(friendly_name: str, description: str, ips: tuple[str, ...]) -> bool:
    """Return True for Windows NDIS filter shims and unused tunnel miniports."""
    if any(_is_usable_ipv4(ip) for ip in ips):
        return False
    name_lower = friendly_name.lower()
    desc_lower = description.lower()
    if any(suffix in name_lower for suffix in FILTER_ADAPTER_SUFFIXES):
        return True
    if any(kw in name_lower or kw in desc_lower for kw in NOISY_ADAPTER_KEYWORDS):
        return True
    return False


def _build_scapy_iface_lookup() -> dict[str, Any]:
    """Map GUIDs, network names, and friendly names to Scapy interface objects."""
    lookup: dict[str, Any] = {}
    for iface in conf.ifaces.values():
        for attr in ("guid", "network_name", "name", "description"):
            val = getattr(iface, attr, None)
            if val:
                lookup[str(val).lower()] = iface
    return lookup


def list_network_interfaces(include_all: bool = False) -> list[NetworkInterfaceInfo]:
    """Discover Windows network interfaces with friendly names and active status."""
    scapy_lookup = _build_scapy_iface_lookup()
    default_iface_name = (_get_default_route_iface_name() or "").lower()

    raw_interfaces: list[dict[str, Any]] = []
    if get_windows_if_list is not None:
        try:
            raw_interfaces = get_windows_if_list()
        except Exception:
            raw_interfaces = []

    interfaces: list[NetworkInterfaceInfo] = []
    seen_keys: set[str] = set()
    seen_names: set[str] = set()

    for entry in raw_interfaces:
        friendly_name = str(entry.get("name") or entry.get("description") or "Unknown").strip()
        description = str(entry.get("description") or friendly_name).strip()
        guid = str(entry.get("guid") or "").strip()
        ips = tuple(str(ip) for ip in (entry.get("ips") or []) if ip)

        if not include_all and _is_noisy_virtual_filter(friendly_name, description, ips):
            continue

        scapy_iface = (
            scapy_lookup.get(guid.lower())
            or scapy_lookup.get(friendly_name.lower())
            or scapy_lookup.get(description.lower())
            or friendly_name
        )

        combined_text = f"{friendly_name} {description}".lower()
        is_wifi = any(kw in combined_text for kw in WIFI_KEYWORDS)
        is_loopback = any(kw in combined_text for kw in LOOPBACK_KEYWORDS)
        has_active_ipv4 = any(_is_usable_ipv4(ip) for ip in ips)

        scapy_names = {
            str(getattr(scapy_iface, "name", "")).lower(),
            str(getattr(scapy_iface, "network_name", "")).lower(),
            str(getattr(scapy_iface, "guid", "")).lower(),
            friendly_name.lower(),
        }
        is_default_route = bool(default_iface_name and default_iface_name in scapy_names)

        dedup_key = (guid or friendly_name).lower()
        seen_keys.add(dedup_key)
        seen_names.add(friendly_name.lower())

        interfaces.append(
            NetworkInterfaceInfo(
                index=len(interfaces) + 1,
                friendly_name=friendly_name,
                description=description,
                scapy_iface=scapy_iface,
                ips=ips,
                is_wifi=is_wifi,
                is_loopback=is_loopback,
                has_active_ipv4=has_active_ipv4,
                is_default_route=is_default_route,
            )
        )

    # Ensure Loopback or other Scapy-known interfaces missing from get_windows_if_list appear.
    for iface in conf.ifaces.values():
        guid = str(getattr(iface, "guid", "") or "").strip()
        name = str(getattr(iface, "name", "") or "").strip()
        description = str(getattr(iface, "description", "") or name).strip()
        dedup_key = (guid or name).lower()
        if not dedup_key or dedup_key in seen_keys or name.lower() in seen_names:
            continue

        ip_list: list[str] = []
        if getattr(iface, "ip", None):
            ip_list.append(str(iface.ip))
        for ip in getattr(iface, "ips", {}).get(4, []):
            if str(ip) not in ip_list:
                ip_list.append(str(ip))

        if not include_all and _is_noisy_virtual_filter(name, description, tuple(ip_list)):
            continue

        seen_keys.add(dedup_key)
        seen_names.add(name.lower())

        combined_text = f"{name} {description}".lower()
        is_wifi = any(kw in combined_text for kw in WIFI_KEYWORDS)
        is_loopback = any(kw in combined_text for kw in LOOPBACK_KEYWORDS)
        has_active_ipv4 = any(_is_usable_ipv4(ip) for ip in ip_list)
        is_default_route = bool(
            default_iface_name
            and default_iface_name
            in {name.lower(), str(getattr(iface, "network_name", "")).lower(), guid.lower()}
        )

        interfaces.append(
            NetworkInterfaceInfo(
                index=len(interfaces) + 1,
                friendly_name=name or description or "Unknown",
                description=description,
                scapy_iface=iface,
                ips=tuple(ip_list),
                is_wifi=is_wifi,
                is_loopback=is_loopback,
                has_active_ipv4=has_active_ipv4,
                is_default_route=is_default_route,
            )
        )

    return interfaces


def detect_active_wifi_interface(
    interfaces: list[NetworkInterfaceInfo],
) -> NetworkInterfaceInfo | None:
    """Select the best active Wi-Fi interface, falling back to default-route interface."""
    if not interfaces:
        return None

    # Priority 1: Wi-Fi interface that is also the default route and has active IPv4
    for iface in interfaces:
        if iface.is_wifi and iface.is_default_route and iface.has_active_ipv4:
            return iface

    # Priority 2: Any Wi-Fi interface with an active IPv4 address
    for iface in interfaces:
        if iface.is_wifi and iface.has_active_ipv4:
            return iface

    # Priority 3: Default-route interface (e.g., Ethernet if Wi-Fi is disconnected)
    for iface in interfaces:
        if iface.is_default_route and not iface.is_loopback:
            return iface

    # Priority 4: Any Wi-Fi interface, even if currently disconnected
    for iface in interfaces:
        if iface.is_wifi:
            return iface

    return interfaces[0]


def _format_iface_ips(ips: tuple[str, ...]) -> str:
    """Return a concise IPv4-first address summary for interface display."""
    ipv4s = [ip for ip in ips if ":" not in ip]
    if ipv4s:
        return ", ".join(ipv4s[:2])
    if ips:
        return ips[0]
    return "No IP"


def print_interfaces(
    interfaces: list[NetworkInterfaceInfo],
    recommended: NetworkInterfaceInfo | None,
) -> None:
    """Display available network interfaces cleanly in the console."""
    print("\nAvailable Windows Network Interfaces:")
    print("-" * 112)
    print(f"{'#':<4} {'Friendly Name':<28} {'IP Address':<18} {'Status':<21} {'Description'}")
    print("-" * 112)

    for iface in interfaces:
        tags: list[str] = []
        if recommended and iface.index == recommended.index:
            tags.append("AUTO")
        if iface.is_wifi:
            tags.append("Wi-Fi")
        elif iface.is_loopback:
            tags.append("Loopback")
        if iface.has_active_ipv4:
            tags.append("Active")
        status_str = ", ".join(tags) if tags else "-"
        ip_str = _format_iface_ips(iface.ips)
        print(
            f"{iface.index:<4} "
            f"{iface.friendly_name[:27]:<28} "
            f"{ip_str[:17]:<18} "
            f"{status_str[:20]:<21} "
            f"{iface.description[:38]}"
        )
    print("-" * 112)


def select_interface_interactive(
    interfaces: list[NetworkInterfaceInfo],
    recommended: NetworkInterfaceInfo | None,
) -> NetworkInterfaceInfo:
    """Prompt the user to pick an interface or accept the auto-detected Wi-Fi one."""
    print_interfaces(interfaces, recommended)
    default_label = (
        f" [{recommended.index}: {recommended.friendly_name}]" if recommended else ""
    )

    while True:
        try:
            choice = input(
                f"Select interface number (press Enter for auto-detected{default_label}, or 'q' to quit): "
            ).strip()
        except (EOFError, KeyboardInterrupt):
            print("\nCapture cancelled.")
            raise SystemExit(0)

        if choice.lower() == "q":
            raise SystemExit(0)

        if choice == "" and recommended is not None:
            return recommended

        if choice.isdigit():
            idx = int(choice)
            for iface in interfaces:
                if iface.index == idx:
                    return iface

        print(f"Invalid selection '{choice}'. Enter a number between 1 and {len(interfaces)}.")


def extract_tls_client_hello_sni(payload: bytes) -> tuple[bool, str | None]:
    """Detect whether a TCP payload begins with a TLS ClientHello and extract its SNI.

    Returns:
        (is_client_hello, sni_hostname)
    """
    # Minimum TLS Record Header (5) + Handshake Header (4) + ClientHello version/random (34)
    if len(payload) < 43:
        return False, None

    content_type = payload[0]
    record_version = struct.unpack("!H", payload[1:3])[0]
    record_length = struct.unpack("!H", payload[3:5])[0]

    # 0x16 = Handshake
    if content_type != 0x16 or record_version not in TLS_VERSIONS or record_length == 0:
        return False, None

    handshake_type = payload[5]
    # 0x01 = ClientHello
    if handshake_type != 0x01:
        return False, None

    # Parse ClientHello structure carefully with bounds checks (packets may be truncated).
    offset = 9  # 5 (TLS record) + 4 (Handshake type + 3-byte length)
    if offset + 2 + 32 + 1 > len(payload):
        return True, None

    client_version = struct.unpack("!H", payload[offset : offset + 2])[0]
    if client_version not in TLS_VERSIONS:
        return False, None
    offset += 2 + 32  # client_version + 32-byte random

    # Session ID
    session_id_len = payload[offset]
    offset += 1 + session_id_len
    if offset + 2 > len(payload):
        return True, None

    # Cipher Suites
    cipher_suites_len = struct.unpack("!H", payload[offset : offset + 2])[0]
    offset += 2 + cipher_suites_len
    if offset + 1 > len(payload):
        return True, None

    # Compression Methods
    compression_len = payload[offset]
    offset += 1 + compression_len
    if offset + 2 > len(payload):
        return True, None

    # Extensions
    extensions_len = struct.unpack("!H", payload[offset : offset + 2])[0]
    offset += 2
    extensions_end = min(len(payload), offset + extensions_len)

    while offset + 4 <= extensions_end:
        ext_type, ext_len = struct.unpack("!HH", payload[offset : offset + 4])
        offset += 4
        if offset + ext_len > extensions_end:
            break

        # 0x0000 = server_name (SNI)
        if ext_type == 0x0000 and ext_len >= 5:
            sni_list_len = struct.unpack("!H", payload[offset : offset + 2])[0]
            sni_pos = offset + 2
            sni_end = min(offset + ext_len, sni_pos + sni_list_len)

            while sni_pos + 3 <= sni_end:
                name_type = payload[sni_pos]
                name_len = struct.unpack("!H", payload[sni_pos + 1 : sni_pos + 3])[0]
                sni_pos += 3
                if sni_pos + name_len > sni_end:
                    break
                if name_type == 0x00 and name_len > 0:
                    hostname = payload[sni_pos : sni_pos + name_len].decode(
                        "utf-8", errors="replace"
                    )
                    return True, hostname
                sni_pos += name_len

        offset += ext_len

    return True, None


def _extract_dns_summary(pkt: Any) -> str:
    """Return a concise DNS query summary when present."""
    if not pkt.haslayer(DNS):
        return "DNS Packet"
    dns_layer = pkt[DNS]
    try:
        if getattr(dns_layer, "qr", 0) == 0 and getattr(dns_layer, "qd", None):
            qname = dns_layer.qd.qname
            if isinstance(qname, bytes):
                qname = qname.decode("utf-8", errors="replace")
            return f"Query: {str(qname).rstrip('.')}"
        if getattr(dns_layer, "qr", 0) == 1:
            return "DNS Response"
    except Exception:
        pass
    return "DNS Packet"


def parse_packet(pkt: Any) -> ParsedPacket | None:
    """Extract formatted fields from an IPv4 or IPv6 packet."""
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    else:
        return None

    timestamp = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3]
    size_bytes = len(pkt)
    src_port = "-"
    dst_port = "-"
    protocol = "OTHER"
    info = ""

    if pkt.haslayer(TCP):
        tcp_layer = pkt[TCP]
        sport = int(tcp_layer.sport)
        dport = int(tcp_layer.dport)
        src_port = str(sport)
        dst_port = str(dport)

        raw_payload = bytes(tcp_layer.payload) if tcp_layer.payload else b""
        is_client_hello, sni = extract_tls_client_hello_sni(raw_payload)

        if sport == 443 or dport == 443 or is_client_hello:
            protocol = "HTTPS/TLS"
            if is_client_hello and sni:
                info = f"SNI: {sni} | [Encrypted HTTPS Payload]"
            elif is_client_hello:
                info = "TLS ClientHello (No SNI) | [Encrypted HTTPS Payload]"
            else:
                info = "[Encrypted HTTPS Payload]"
        elif sport == 53 or dport == 53 or pkt.haslayer(DNS):
            protocol = "DNS"
            info = _extract_dns_summary(pkt)
        else:
            protocol = "TCP"
            flags = str(tcp_layer.flags)
            info = f"Flags: {flags} | Payload: {len(raw_payload)}B"

    elif pkt.haslayer(UDP):
        udp_layer = pkt[UDP]
        sport = int(udp_layer.sport)
        dport = int(udp_layer.dport)
        src_port = str(sport)
        dst_port = str(dport)

        if sport == 53 or dport == 53 or pkt.haslayer(DNS):
            protocol = "DNS"
            info = _extract_dns_summary(pkt)
        else:
            protocol = "UDP"
            payload_len = len(bytes(udp_layer.payload)) if udp_layer.payload else 0
            info = f"Payload: {payload_len}B"

    elif pkt.haslayer(ICMP) or pkt.haslayer(ICMPv6EchoRequest) or pkt.haslayer(ICMPv6EchoReply):
        protocol = "ICMP"
        if pkt.haslayer(ICMP):
            info = f"Type: {pkt[ICMP].type} Code: {pkt[ICMP].code}"
        else:
            info = "ICMPv6"
    else:
        return None

    return ParsedPacket(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        size_bytes=size_bytes,
        info=info,
    )


def print_table_header() -> None:
    """Print column headers for the live packet table."""
    header = (
        f"{'Timestamp':<13} "
        f"{'Source IP':<24} "
        f"{'SPort':<6} "
        f"{'Destination IP':<24} "
        f"{'DPort':<6} "
        f"{'Protocol':<10} "
        f"{'Bytes':<6} "
        f"{'Payload / Details'}"
    )
    print("\n" + header)
    print("-" * 130)


def format_packet_row(parsed: ParsedPacket) -> str:
    """Format a ParsedPacket into a clean single-line console row."""
    return (
        f"{parsed.timestamp:<13} "
        f"{parsed.src_ip[:23]:<24} "
        f"{parsed.src_port:<6} "
        f"{parsed.dst_ip[:23]:<24} "
        f"{parsed.dst_port:<6} "
        f"{parsed.protocol:<10} "
        f"{parsed.size_bytes:<6} "
        f"{parsed.info}"
    )


def validate_capture_prerequisites() -> None:
    """Verify Npcap and Administrator privileges before starting live capture."""
    errors: list[str] = []

    if sys.platform == "win32" and not is_npcap_installed():
        errors.append(
            "Npcap does not appear to be installed.\n"
            "  -> Download and install Npcap from https://npcap.com/\n"
            "  -> Recommended: Enable 'Install Npcap in WinPcap API-compatible Mode' during setup."
        )

    if sys.platform == "win32" and not is_admin():
        errors.append(
            "Administrator privileges are required for live packet capture on Windows.\n"
            "  -> Close this terminal, right-click PowerShell or Windows Terminal,\n"
            "     select 'Run as Administrator', and run this script again."
        )

    if errors:
        print("\n[ERROR] Cannot start live packet capture:", file=sys.stderr)
        for idx, msg in enumerate(errors, start=1):
            print(f"\n{idx}. {msg}", file=sys.stderr)
        raise SystemExit(1)


def find_interface_by_query(
    interfaces: list[NetworkInterfaceInfo],
    query: str,
) -> NetworkInterfaceInfo | None:
    """Match an interface by numeric index or case-insensitive friendly name/description."""
    if query.isdigit():
        idx = int(query)
        for iface in interfaces:
            if iface.index == idx:
                return iface

    q_lower = query.strip().lower()
    for iface in interfaces:
        if iface.friendly_name.lower() == q_lower:
            return iface
    for iface in interfaces:
        if q_lower in iface.friendly_name.lower() or q_lower in iface.description.lower():
            return iface
    return None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line options for the Week 1 sniffer."""
    parser = argparse.ArgumentParser(
        description="NetPulse Week 1: Real-time Windows packet sniffer with HTTPS SNI extraction."
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List available Windows network interfaces and exit.",
    )
    parser.add_argument(
        "--auto",
        action="store_true",
        help="Automatically select the active Wi-Fi interface without prompting.",
    )
    parser.add_argument(
        "--iface",
        type=str,
        default=None,
        help="Interface index or friendly name (e.g., 'Wi-Fi', 'Ethernet', '1').",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Stop after capturing N packets (0 = capture continuously until Ctrl+C).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Optional capture duration limit in seconds.",
    )
    parser.add_argument(
        "--filter",
        dest="bpf_filter",
        type=str,
        default="",
        help="Optional BPF capture filter (e.g., 'tcp port 443' or 'udp port 53').",
    )
    parser.add_argument(
        "--all-interfaces",
        action="store_true",
        help="Include low-level Windows filter/miniport adapters when listing interfaces.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Entry point for NetPulse Week 1 packet sniffer."""
    args = parse_args(argv)
    interfaces = list_network_interfaces(include_all=args.all_interfaces)
    recommended = detect_active_wifi_interface(interfaces)

    if args.list:
        if not interfaces:
            print("[WARN] No network interfaces detected.", file=sys.stderr)
            return 1
        print_interfaces(interfaces, recommended)
        return 0

    validate_capture_prerequisites()

    if not interfaces:
        print(
            "[ERROR] No capture-capable network interfaces found. Ensure Npcap is installed.",
            file=sys.stderr,
        )
        return 1

    if args.iface:
        selected = find_interface_by_query(interfaces, args.iface)
        if selected is None:
            print(f"[ERROR] Interface '{args.iface}' not found.", file=sys.stderr)
            print_interfaces(interfaces, recommended)
            return 1
    elif args.auto:
        if recommended is None:
            print("[ERROR] Could not auto-detect an active network interface.", file=sys.stderr)
            return 1
        selected = recommended
    else:
        selected = select_interface_interactive(interfaces, recommended)

    print(
        f"\n[NetPulse] Starting live capture on: {selected.friendly_name} "
        f"({_format_iface_ips(selected.ips)})"
    )
    if args.bpf_filter:
        print(f"[NetPulse] BPF Filter: {args.bpf_filter}")
    print("[NetPulse] Press Ctrl+C to stop capture.")
    print_table_header()

    captured_count = 0
    https_count = 0
    sni_domains: set[str] = set()

    def handle_packet(pkt: Any) -> None:
        nonlocal captured_count, https_count
        parsed = parse_packet(pkt)
        if parsed is None:
            return
        captured_count += 1
        if parsed.protocol == "HTTPS/TLS":
            https_count += 1
            if parsed.info.startswith("SNI: "):
                domain = parsed.info.split(" | ", 1)[0].removeprefix("SNI: ").strip()
                if domain:
                    sni_domains.add(domain)
        print(format_packet_row(parsed), flush=True)

    try:
        sniff_kwargs: dict[str, Any] = {
            "iface": selected.scapy_iface,
            "prn": handle_packet,
            "store": False,
        }
        if args.count > 0:
            sniff_kwargs["count"] = args.count
        if args.timeout is not None and args.timeout > 0:
            sniff_kwargs["timeout"] = args.timeout
        if args.bpf_filter:
            sniff_kwargs["filter"] = args.bpf_filter

        sniff(**sniff_kwargs)
    except KeyboardInterrupt:
        pass
    except (PermissionError, OSError, RuntimeError, Scapy_Exception) as exc:
        err_text = str(exc)
        print(f"\n[ERROR] Packet capture failed: {err_text}", file=sys.stderr)
        lowered = err_text.lower()
        if "pcap" in lowered or "wpcap" in lowered or "npcap" in lowered or "provider" in lowered:
            print(
                "  -> Npcap appears missing or misconfigured. Install Npcap from https://npcap.com/",
                file=sys.stderr,
            )
        elif "access" in lowered or "denied" in lowered or "permission" in lowered or "privilege" in lowered:
            print(
                "  -> Insufficient privileges. Re-run PowerShell as Administrator.",
                file=sys.stderr,
            )
        return 1

    print("-" * 130)
    print(
        f"[NetPulse] Capture stopped. Displayed packets: {captured_count} | "
        f"HTTPS/TLS packets: {https_count} | Unique SNI domains: {len(sni_domains)}"
    )
    if sni_domains:
        print(f"[NetPulse] Observed SNI domains: {', '.join(sorted(sni_domains))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
