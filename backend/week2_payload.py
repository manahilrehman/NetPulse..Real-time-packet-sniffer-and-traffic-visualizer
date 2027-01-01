"""NetPulse Week 2: Payload / Content Inspector.

Clearly identifies encrypted HTTPS/TLS payloads (stating that payload content
is encrypted/protected) and safely inspects unencrypted or test payloads to
detect plain text or image signatures (PNG, JPEG, GIF, WebP).
"""

from __future__ import annotations

from dataclasses import dataclass
import base64
import json
import struct
from typing import Any

try:
    from scapy.all import Raw  # type: ignore
    from scapy.layers.inet import ICMP, TCP, UDP  # type: ignore
except ImportError:  # pragma: no cover - Scapy is verified in week1_sniffer
    Raw = None  # type: ignore
    TCP = None  # type: ignore
    UDP = None  # type: ignore
    ICMP = None  # type: ignore

try:
    from backend.week1_sniffer import (
        ParsedPacket,
        TLS_VERSIONS,
        extract_tls_client_hello_sni,
        parse_packet,
    )
except ImportError:
    from week1_sniffer import (  # type: ignore
        ParsedPacket,
        TLS_VERSIONS,
        extract_tls_client_hello_sni,
        parse_packet,
    )


TLS_CONTENT_TYPES: dict[int, str] = {
    0x14: "ChangeCipherSpec",
    0x15: "Alert",
    0x16: "Handshake",
    0x17: "ApplicationData",
}

TLS_VERSION_NAMES: dict[int, str] = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2/1.3 Record",
    0x0304: "TLS 1.3",
}

HTTP_PREFIXES: tuple[bytes, ...] = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"HTTP/1.",
    b"HTTP/2",
)


@dataclass(frozen=True)
class PayloadInspectionResult:
    """Structured result from inspecting a packet or raw test payload."""

    status: str
    content_type: str
    is_encrypted: bool
    size_bytes: int
    preview: str
    metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "status": self.status,
            "content_type": self.content_type,
            "is_encrypted": self.is_encrypted,
            "size_bytes": self.size_bytes,
            "preview": self.preview,
            "metadata": dict(self.metadata),
        }


def _parse_tls_record_info(payload: bytes) -> dict[str, Any] | None:
    """Return TLS record metadata if payload begins with a valid TLS record header."""
    if len(payload) < 5:
        return None
    record_type = payload[0]
    version = struct.unpack("!H", payload[1:3])[0]
    record_len = struct.unpack("!H", payload[3:5])[0]
    if record_type not in TLS_CONTENT_TYPES or version not in TLS_VERSIONS or record_len == 0:
        return None

    info: dict[str, Any] = {
        "tls_record_type": TLS_CONTENT_TYPES[record_type],
        "tls_version": TLS_VERSION_NAMES.get(version, hex(version)),
        "tls_record_length": record_len,
    }
    is_client_hello, sni = extract_tls_client_hello_sni(payload)
    if is_client_hello:
        info["tls_handshake"] = "ClientHello"
        if sni:
            info["sni"] = sni
    return info


def _parse_jpeg_dimensions(payload: bytes) -> tuple[int, int] | None:
    """Scan JPEG SOF markers within available bytes to extract width and height."""
    idx = 2
    length = len(payload)
    while idx + 4 <= length:
        if payload[idx] != 0xFF:
            break
        while idx < length and payload[idx] == 0xFF:
            idx += 1
        if idx >= length:
            break
        marker = payload[idx]
        idx += 1
        if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
            continue
        if idx + 2 > length:
            break
        seg_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        if seg_len < 2 or idx + seg_len > length:
            break
        if marker in (0xC0, 0xC1, 0xC2, 0xC3) and seg_len >= 7:
            height, width = struct.unpack("!HH", payload[idx + 3 : idx + 7])
            return width, height
        idx += seg_len
    return None


def _parse_webp_dimensions(payload: bytes) -> tuple[int, int] | None:
    """Extract dimensions from a RIFF/WEBP header if the first chunk is present."""
    if len(payload) < 30:
        return None
    chunk_fourcc = payload[12:16]
    if chunk_fourcc == b"VP8X" and len(payload) >= 30:
        width = 1 + int.from_bytes(payload[24:27], "little")
        height = 1 + int.from_bytes(payload[27:30], "little")
        return width, height
    if chunk_fourcc == b"VP8 " and len(payload) >= 30 and payload[23:26] == b"\x9d\x01\x2a":
        width, height = struct.unpack("<HH", payload[26:30])
        return width & 0x3FFF, height & 0x3FFF
    if chunk_fourcc == b"VP8L" and len(payload) >= 25 and payload[20] == 0x2F:
        bits = struct.unpack("<I", payload[21:25])[0]
        width = (bits & 0x3FFF) + 1
        height = ((bits >> 14) & 0x3FFF) + 1
        return width, height
    return None


def detect_image_signature(payload: bytes) -> dict[str, Any] | None:
    """Detect PNG, JPEG, GIF, or WebP magic bytes and return safe metadata."""
    if payload.startswith(b"\x89PNG\r\n\x1a\n"):
        meta: dict[str, Any] = {
            "format": "PNG",
            "content_type": "image/png",
            "signature_hex": payload[:8].hex(" "),
        }
        if len(payload) >= 24 and payload[12:16] == b"IHDR":
            width, height = struct.unpack("!II", payload[16:24])
            meta["width"] = width
            meta["height"] = height
        return meta

    if payload.startswith(b"\xff\xd8\xff"):
        meta = {
            "format": "JPEG",
            "content_type": "image/jpeg",
            "signature_hex": payload[:3].hex(" "),
        }
        dims = _parse_jpeg_dimensions(payload)
        if dims is not None:
            meta["width"], meta["height"] = dims
        return meta

    if payload.startswith((b"GIF87a", b"GIF89a")):
        meta = {
            "format": "GIF",
            "content_type": "image/gif",
            "version": payload[:6].decode("ascii"),
            "signature_hex": payload[:6].hex(" "),
        }
        if len(payload) >= 10:
            width, height = struct.unpack("<HH", payload[6:10])
            meta["width"] = width
            meta["height"] = height
        return meta

    if payload.startswith(b"RIFF") and len(payload) >= 12 and payload[8:12] == b"WEBP":
        meta = {
            "format": "WebP",
            "content_type": "image/webp",
            "signature_hex": payload[:12].hex(" "),
        }
        dims = _parse_webp_dimensions(payload)
        if dims is not None:
            meta["width"], meta["height"] = dims
        return meta

    return None


def _build_safe_text_preview(text: str, max_chars: int) -> str:
    """Sanitize control characters and truncate text for safe console display."""
    cleaned_chars: list[str] = []
    for ch in text:
        if ch in ("\r", "\n", "\t"):
            cleaned_chars.append(" ")
        elif ch.isprintable():
            cleaned_chars.append(ch)
        else:
            cleaned_chars.append(".")
    collapsed = " ".join("".join(cleaned_chars).split())
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[: max(0, max_chars - 3)] + "..."


def _classify_plaintext(payload: bytes, max_preview_chars: int) -> PayloadInspectionResult | None:
    """Attempt UTF-8 decoding and classify printable plaintext (HTTP, JSON, plain text)."""
    if b"\x00" in payload:
        return None

    try:
        decoded = payload.decode("utf-8")
    except UnicodeDecodeError:
        return None

    if not decoded:
        return None

    printable_count = sum(
        1 for ch in decoded if ch.isprintable() or ch in ("\r", "\n", "\t")
    )
    if (printable_count / len(decoded)) < 0.90:
        return None

    stripped = decoded.lstrip()
    content_type = "text/plain"
    if any(payload.lstrip().startswith(prefix) for prefix in HTTP_PREFIXES):
        content_type = "text/http"
    elif stripped.startswith(("{", "[")):
        try:
            json.loads(stripped)
            content_type = "application/json"
        except json.JSONDecodeError:
            pass

    preview = _build_safe_text_preview(decoded, max_preview_chars)
    lines = decoded.splitlines()
    return PayloadInspectionResult(
        status="PLAINTEXT",
        content_type=content_type,
        is_encrypted=False,
        size_bytes=len(payload),
        preview=preview,
        metadata={
            "encoding": "utf-8",
            "line_count": len(lines),
            "char_count": len(decoded),
            "hex_dump": format_hex_dump(payload),
        },
    )


def format_hex_dump(payload: bytes, max_bytes: int = 128) -> str:
    """Render a classic Wireshark-style offset + hex + ASCII dump (bounded)."""
    sample = payload[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(sample), 16):
        chunk = sample[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part:<47}  |{ascii_part}|")
    if len(payload) > max_bytes:
        lines.append(f"... ({len(payload) - max_bytes} more byte(s) omitted)")
    return "\n".join(lines)


def _build_safe_image_data_uri(payload: bytes, img_meta: dict[str, Any]) -> str | None:
    """Return a base64 data URI only when an unencrypted small image looks complete."""
    if not payload or len(payload) > 65536:
        return None
    fmt = img_meta.get("format")
    content_type = img_meta.get("content_type")
    if not content_type:
        return None
    is_complete = False
    if fmt == "PNG" and b"IEND" in payload:
        is_complete = True
    elif fmt == "JPEG" and payload.endswith(b"\xff\xd9"):
        is_complete = True
    elif fmt == "GIF" and payload.endswith(b";"):
        is_complete = True
    elif fmt == "WebP" and len(payload) >= 12:
        riff_size = struct.unpack("<I", payload[4:8])[0]
        is_complete = len(payload) >= riff_size + 8
    if not is_complete:
        return None
    encoded = base64.b64encode(payload).decode("ascii")
    return f"data:{content_type};base64,{encoded}"


def _format_image_preview(img_meta: dict[str, Any], size_bytes: int) -> str:
    """Create a concise human-readable summary for a detected image payload."""
    fmt = img_meta["format"]
    dims = (
        f"{img_meta['width']}x{img_meta['height']}, "
        if "width" in img_meta and "height" in img_meta
        else ""
    )
    return (
        f"{fmt} image signature detected ({dims}{size_bytes} bytes, "
        f"magic: {img_meta['signature_hex']})"
    )


def inspect_payload(
    payload: bytes,
    *,
    protocol: str = "",
    src_port: int | None = None,
    dst_port: int | None = None,
    max_preview_chars: int = 80,
) -> PayloadInspectionResult:
    """Inspect raw payload bytes for HTTPS/TLS encryption, images, or plaintext."""
    size_bytes = len(payload)
    proto_upper = protocol.strip().upper()
    is_tls_port = src_port == 443 or dst_port == 443 or proto_upper == "HTTPS/TLS"
    tls_info = _parse_tls_record_info(payload)

    if size_bytes == 0:
        if is_tls_port:
            return PayloadInspectionResult(
                status="EMPTY",
                content_type="HTTPS/TLS (No Payload)",
                is_encrypted=True,
                size_bytes=0,
                preview="No payload bytes (HTTPS/TLS transport control packet).",
                metadata={"protocol": protocol or "HTTPS/TLS"},
            )
        return PayloadInspectionResult(
            status="EMPTY",
            content_type="none/empty",
            is_encrypted=False,
            size_bytes=0,
            preview="Empty payload (0 bytes).",
            metadata={"protocol": protocol or "Unknown"},
        )

    if is_tls_port or tls_info is not None:
        meta = dict(tls_info or {})
        meta.setdefault("protection", "encrypted/protected")
        details: list[str] = []
        if "tls_handshake" in meta:
            details.append(meta["tls_handshake"])
        elif "tls_record_type" in meta:
            details.append(meta["tls_record_type"])
        if "sni" in meta:
            details.append(f"SNI: {meta['sni']}")
        detail_suffix = f" [{' | '.join(details)}]" if details else ""

        return PayloadInspectionResult(
            status="ENCRYPTED",
            content_type="HTTPS/TLS (Encrypted)",
            is_encrypted=True,
            size_bytes=size_bytes,
            preview=(
                f"Payload content is encrypted/protected (HTTPS/TLS, {size_bytes} bytes)."
                f"{detail_suffix}"
            ),
            metadata=meta,
        )

    # Check direct image magic bytes first.
    img_meta = detect_image_signature(payload)
    if img_meta is not None:
        img_meta["hex_dump"] = format_hex_dump(payload)
        data_uri = _build_safe_image_data_uri(payload, img_meta)
        if data_uri:
            img_meta["image_data_uri"] = data_uri
        return PayloadInspectionResult(
            status="IMAGE",
            content_type=img_meta["content_type"],
            is_encrypted=False,
            size_bytes=size_bytes,
            preview=_format_image_preview(img_meta, size_bytes),
            metadata=img_meta,
        )

    # Also check HTTP responses carrying an embedded image body after headers.
    if any(payload.startswith(prefix) for prefix in HTTP_PREFIXES) and b"\r\n\r\n" in payload:
        header_bytes, body_bytes = payload.split(b"\r\n\r\n", 1)
        body_img = detect_image_signature(body_bytes)
        if body_img is not None:
            header_line = _build_safe_text_preview(
                header_bytes.decode("utf-8", errors="replace").splitlines()[0],
                max_preview_chars,
            )
            body_img["http_status_line"] = header_line
            body_img["http_body_bytes"] = len(body_bytes)
            body_img["hex_dump"] = format_hex_dump(payload)
            data_uri = _build_safe_image_data_uri(body_bytes, body_img)
            if data_uri:
                body_img["image_data_uri"] = data_uri
            return PayloadInspectionResult(
                status="IMAGE",
                content_type=body_img["content_type"],
                is_encrypted=False,
                size_bytes=size_bytes,
                preview=f"HTTP ({header_line}) -> {_format_image_preview(body_img, len(body_bytes))}",
                metadata=body_img,
            )

    plaintext_result = _classify_plaintext(payload, max_preview_chars=max_preview_chars)
    if plaintext_result is not None:
        return plaintext_result

    hex_sample = payload[:16].hex(" ")
    suffix = " ..." if size_bytes > 16 else ""
    content_type = "application/dns" if proto_upper == "DNS" else "application/octet-stream"
    return PayloadInspectionResult(
        status="BINARY",
        content_type=content_type,
        is_encrypted=False,
        size_bytes=size_bytes,
        preview=f"Unencrypted binary payload ({size_bytes} bytes, hex: {hex_sample}{suffix})",
        metadata={
            "head_hex": hex_sample,
            "hex_dump": format_hex_dump(payload),
        },
    )


def extract_scapy_payload(packet: Any) -> tuple[bytes, int | None, int | None]:
    """Extract (payload_bytes, src_port, dst_port) from a Scapy packet."""
    if TCP is not None and packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        raw = bytes(tcp_layer.payload) if tcp_layer.payload else b""
        return raw, int(tcp_layer.sport), int(tcp_layer.dport)

    if UDP is not None and packet.haslayer(UDP):
        udp_layer = packet[UDP]
        raw = bytes(udp_layer.payload) if udp_layer.payload else b""
        return raw, int(udp_layer.sport), int(udp_layer.dport)

    if ICMP is not None and packet.haslayer(ICMP):
        icmp_layer = packet[ICMP]
        raw = bytes(icmp_layer.payload) if icmp_layer.payload else b""
        return raw, None, None

    if Raw is not None and packet.haslayer(Raw):
        return bytes(packet[Raw].load), None, None

    return b"", None, None


def inspect_packet_payload(
    packet: Any,
    parsed: ParsedPacket | None = None,
    *,
    max_preview_chars: int = 80,
) -> PayloadInspectionResult:
    """Inspect the transport payload of a Scapy packet using Week 1 protocol context."""
    resolved = parsed or parse_packet(packet)
    protocol = resolved.protocol if resolved is not None else ""
    payload_bytes, sport, dport = extract_scapy_payload(packet)
    return inspect_payload(
        payload_bytes,
        protocol=protocol,
        src_port=sport,
        dst_port=dport,
        max_preview_chars=max_preview_chars,
    )


def format_payload_summary(
    records: list[tuple[Any, PayloadInspectionResult]],
) -> str:
    """Render a clean console summary of payload inspection outcomes."""
    lines = [
        "=" * 78,
        "WEEK 2: PAYLOAD / CONTENT INSPECTOR",
        "=" * 78,
    ]

    if not records:
        lines.append("  No packets inspected.")
        lines.append("=" * 78)
        return "\n".join(lines)

    status_counts: dict[str, int] = {}
    for _, result in records:
        status_counts[result.status] = status_counts.get(result.status, 0) + 1

    counts_str = " | ".join(f"{k}: {v}" for k, v in sorted(status_counts.items()))
    lines.append(f"Inspected Packets: {len(records)} ({counts_str})")
    lines.append("")

    # Show up to 15 representative non-empty/encrypted/image/plaintext entries cleanly.
    displayed = 0
    for pkt_info, result in records:
        if result.status == "EMPTY" and len(records) > 10:
            continue
        if isinstance(pkt_info, ParsedPacket):
            src, dst, proto = pkt_info.src_ip, pkt_info.dst_ip, pkt_info.protocol
        elif isinstance(pkt_info, dict):
            src = str(pkt_info.get("src_ip") or "?")
            dst = str(pkt_info.get("dst_ip") or "?")
            proto = str(pkt_info.get("protocol") or "?")
        else:
            src, dst, proto = "?", "?", "?"
        lines.append(
            f"  [{result.status:<9}] {src} -> {dst} ({proto}) | "
            f"Type: {result.content_type} | {result.size_bytes} B"
        )
        lines.append(f"             {result.preview}")
        displayed += 1
        if displayed >= 15:
            remaining = len(records) - displayed
            if remaining > 0:
                lines.append(f"  ... ({remaining} additional packet(s) omitted)")
            break

    if displayed == 0:
        lines.append("  All captured packets had empty transport payloads (e.g., TCP ACKs).")

    lines.append("=" * 78)
    return "\n".join(lines)
