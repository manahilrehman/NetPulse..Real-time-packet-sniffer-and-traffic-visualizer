"""NetPulse All-in-One Network & Security Toolkit.

Provides built-in diagnostic tools that users normally visit separate websites
for: SSL/TLS certificate inspection, DNS lookup, IP & CIDR subnet calculation,
service port reachability/latency, payload encoding/hashing, and PCAP file parsing.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import tempfile
import time
from typing import Any
from urllib.parse import quote, unquote

from scapy.all import rdpcap  # type: ignore

try:
    from backend.week2_analyzer import classify_ip_scope
except ImportError:
    from week2_analyzer import classify_ip_scope  # type: ignore


def _clean_hostname(raw: str) -> str:
    """Normalize a user-entered domain or URL into a bare hostname."""
    val = raw.strip()
    if "://" in val:
        val = val.split("://", 1)[1]
    val = val.split("/", 1)[0].split("?", 1)[0]
    if ":" in val and not val.startswith("["):
        host_part, maybe_port = val.rsplit(":", 1)
        if maybe_port.isdigit():
            val = host_part
    return val.strip().rstrip(".")


def _flatten_x509_name(name_tuple: Any) -> dict[str, str]:
    """Convert ssl.getpeercert() nested subject/issuer tuples into a flat dict."""
    result: dict[str, str] = {}
    for rdn in name_tuple or ():
        for key, value in rdn:
            result[str(key)] = str(value)
    return result


def inspect_ssl_certificate(
    host: str,
    port: int = 443,
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Connect over TLS and return certificate issuer, validity, cipher, and SANs."""
    clean_host = _clean_hostname(host)
    if not clean_host:
        raise ValueError("Please provide a valid hostname (e.g., github.com).")
    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")

    ctx = ssl.create_default_context()
    start = time.perf_counter()
    with socket.create_connection((clean_host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=clean_host) as tls_sock:
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            cert = tls_sock.getpeercert() or {}
            cipher = tls_sock.cipher()
            tls_version = tls_sock.version() or "Unknown"

    subject = _flatten_x509_name(cert.get("subject"))
    issuer = _flatten_x509_name(cert.get("issuer"))
    san_list = [
        val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"
    ][:12]

    not_before_str = str(cert.get("notBefore") or "")
    not_after_str = str(cert.get("notAfter") or "")
    days_remaining: int | None = None
    status = "Valid"
    if not_after_str:
        try:
            expiry_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_remaining = int((expiry_dt - datetime.now(timezone.utc)).days)
            if days_remaining < 0:
                status = "Expired"
            elif days_remaining <= 14:
                status = "Expiring Soon"
        except ValueError:
            pass

    return {
        "host": clean_host,
        "port": port,
        "status": status,
        "tls_version": tls_version,
        "cipher_suite": cipher[0] if cipher else "Unknown",
        "key_bits": cipher[2] if cipher and len(cipher) > 2 else None,
        "common_name": subject.get("commonName", clean_host),
        "issuer": issuer.get("organizationName") or issuer.get("commonName", "Unknown"),
        "valid_from": not_before_str,
        "valid_until": not_after_str,
        "days_remaining": days_remaining,
        "san_domains": san_list,
        "handshake_ms": latency_ms,
    }


def lookup_dns_records(target: str) -> dict[str, Any]:
    """Resolve IPv4 (A), IPv6 (AAAA), canonical name, and Reverse DNS (PTR)."""
    clean_target = _clean_hostname(target)
    if not clean_target:
        raise ValueError("Please provide a domain name or IP address.")

    # If target is already an IP, perform reverse DNS lookup.
    try:
        ip_obj = ipaddress.ip_address(clean_target)
        ptr_host: str | None = None
        aliases: list[str] = []
        try:
            ptr_host, aliases, _ = socket.gethostbyaddr(str(ip_obj))
        except socket.herror:
            pass
        return {
            "query": str(ip_obj),
            "query_type": "Reverse DNS (IP -> Hostname)",
            "canonical_name": ptr_host,
            "ipv4_addresses": [str(ip_obj)] if ip_obj.version == 4 else [],
            "ipv6_addresses": [str(ip_obj)] if ip_obj.version == 6 else [],
            "aliases": aliases,
            "reverse_ptr": ptr_host,
        }
    except ValueError:
        pass

    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(clean_target, None)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for '{clean_target}': {exc}") from exc
    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

    ipv4s: list[str] = []
    ipv6s: list[str] = []
    for family, _, _, _, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if family == socket.AF_INET and ip_str not in ipv4s:
            ipv4s.append(ip_str)
        elif family == socket.AF_INET6 and ip_str not in ipv6s:
            ipv6s.append(ip_str)

    canonical: str | None = None
    reverse_ptr: str | None = None
    if ipv4s:
        try:
            reverse_ptr, _, _ = socket.gethostbyaddr(ipv4s[0])
        except socket.herror:
            pass
    try:
        canonical = socket.getfqdn(clean_target)
    except Exception:
        canonical = clean_target

    return {
        "query": clean_target,
        "query_type": "Forward DNS (Domain -> IPs)",
        "canonical_name": canonical,
        "ipv4_addresses": ipv4s,
        "ipv6_addresses": ipv6s,
        "reverse_ptr": reverse_ptr,
        "lookup_ms": elapsed_ms,
    }


def analyze_ip_or_subnet(query: str) -> dict[str, Any]:
    """Inspect a single IP address or calculate CIDR subnet boundaries."""
    clean = query.strip()
    if not clean:
        raise ValueError("Enter an IP address (e.g. 8.8.8.8) or CIDR (e.g. 192.168.1.0/24).")

    if "/" in clean:
        try:
            net = ipaddress.ip_network(clean, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR subnet '{clean}': {exc}") from exc

        total_addresses = int(net.num_addresses)
        if net.version == 4 and net.prefixlen < 31:
            hosts = list(net.hosts()) if total_addresses <= 65536 else None
            first_host = str(hosts[0]) if hosts else str(net.network_address + 1)
            last_host = str(hosts[-1]) if hosts else str(net.broadcast_address - 1)
            usable_hosts = max(0, total_addresses - 2)
        elif net.version == 6:
            first_host = str(net.network_address + 1) if total_addresses > 1 else str(net.network_address)
            last_host = str(net.broadcast_address)
            usable_hosts = total_addresses
        else:
            first_host = str(net.network_address)
            last_host = str(net.broadcast_address)
            usable_hosts = total_addresses

        return {
            "kind": "CIDR Subnet",
            "input": str(net),
            "ip_version": f"IPv{net.version}",
            "scope": classify_ip_scope(str(net.network_address)),
            "network_address": str(net.network_address),
            "broadcast_address": str(net.broadcast_address) if net.version == 4 else "N/A (IPv6)",
            "netmask": str(net.netmask),
            "wildcard_mask": str(net.hostmask),
            "prefix_length": net.prefixlen,
            "first_usable_host": first_host,
            "last_usable_host": last_host,
            "total_addresses": total_addresses,
            "usable_hosts": usable_hosts,
        }

    try:
        addr = ipaddress.ip_address(clean)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address '{clean}': {exc}") from exc

    return {
        "kind": "Single IP",
        "input": str(addr),
        "ip_version": f"IPv{addr.version}",
        "scope": classify_ip_scope(str(addr)),
        "is_private": addr.is_private,
        "is_global": addr.is_global,
        "is_loopback": addr.is_loopback,
        "is_multicast": addr.is_multicast,
        "reverse_pointer": addr.reverse_pointer,
        "hex": hex(int(addr)),
        "binary_32bit": f"{int(addr):032b}" if addr.version == 4 else None,
    }


def check_port_reachability(
    host: str,
    port: int = 443,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Perform a single-port TCP reachability and latency check."""
    clean_host = _clean_hostname(host)
    if not clean_host:
        raise ValueError("Please provide a valid host or IP.")
    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")

    try:
        resolved_ip = socket.gethostbyname(clean_host)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve host '{clean_host}': {exc}") from exc

    start = time.perf_counter()
    reachable = False
    status_label = "Closed / Filtered"
    detail = ""
    try:
        with socket.create_connection((resolved_ip, port), timeout=timeout):
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            reachable = True
            status_label = "Open (Reachable)"
            detail = f"TCP handshake succeeded in {latency_ms} ms"
    except socket.timeout:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        status_label = "Timed Out / Filtered"
        detail = f"No response within {timeout:.1f}s"
    except OSError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        status_label = "Closed / Refused"
        detail = str(exc)

    return {
        "host": clean_host,
        "resolved_ip": resolved_ip,
        "scope": classify_ip_scope(resolved_ip),
        "port": port,
        "reachable": reachable,
        "status": status_label,
        "latency_ms": latency_ms,
        "detail": detail,
    }


def transform_payload_text(text: str, operation: str) -> dict[str, Any]:
    """Encode, decode, or hash payload text cleanly."""
    op = operation.strip().lower()
    raw_bytes = text.encode("utf-8")

    if op == "base64_encode":
        out = base64.b64encode(raw_bytes).decode("ascii")
    elif op == "base64_decode":
        try:
            decoded = base64.b64decode(text.strip(), validate=True)
            out = decoded.decode("utf-8", errors="replace")
        except Exception as exc:
            raise ValueError(f"Invalid Base64 input: {exc}") from exc
    elif op == "hex_encode":
        out = raw_bytes.hex(" ")
    elif op == "hex_decode":
        cleaned = "".join(text.split())
        try:
            decoded = bytes.fromhex(cleaned)
            out = decoded.decode("utf-8", errors="replace")
        except ValueError as exc:
            raise ValueError(f"Invalid Hex input: {exc}") from exc
    elif op == "url_encode":
        out = quote(text, safe="")
    elif op == "url_decode":
        out = unquote(text)
    elif op == "sha256":
        out = hashlib.sha256(raw_bytes).hexdigest()
    elif op == "md5":
        out = hashlib.md5(raw_bytes).hexdigest()
    else:
        raise ValueError(f"Unsupported operation '{operation}'.")

    return {
        "operation": op,
        "input_chars": len(text),
        "output": out,
    }


def read_pcap_bytes(data: bytes, max_packets: int = 1000) -> list[Any]:
    """Parse uploaded .pcap / .pcapng bytes into Scapy packet objects safely."""
    if not data:
        raise ValueError("Uploaded PCAP file is empty.")

    fd, tmp_path = tempfile.mkstemp(suffix=".pcap")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        packets = rdpcap(tmp_path, count=max_packets)
        return list(packets)
    except Exception as exc:
        raise ValueError(f"Could not parse capture file: {exc}") from exc
    finally:
        try:
            Path(tmp_path).unlink(missing_ok=True)
        except OSError:
            pass
