"""Shared utilities for UTC timestamps, SHA-256 hashing, and synthetic PCAP generation."""

from __future__ import annotations

import hashlib
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path


def utc_now_iso() -> str:
    """Return current UTC timestamp in explicit ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_utc_iso(epoch_seconds: float) -> str:
    """Format a Unix epoch timestamp as an explicit UTC ISO-8601 string."""
    return datetime.fromtimestamp(float(epoch_seconds), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    """Compute the hex SHA-256 digest of a file using 1 MiB streaming chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _wrap_eth_ipv4(proto: int, src: str, dst: str, l4_payload: bytes) -> bytes:
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(l4_payload),
        1,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return eth + ip + l4_payload


def build_eth_ipv4_tcp(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    flags: int = 0x10,
    payload: int = 20,
    payload_byte: bytes = b"T",
) -> bytes:
    """Construct a synthetic Ethernet II + IPv4 + TCP frame."""
    tcp = struct.pack("!HHIIHHHH", sport, dport, 1, 0, (5 << 12) | flags, 65535, 0, 0) + (payload_byte * payload)
    return _wrap_eth_ipv4(6, src, dst, tcp)


def build_eth_ipv4_udp(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    payload: int = 100,
    payload_byte: bytes = b"U",
) -> bytes:
    """Construct a synthetic Ethernet II + IPv4 + UDP frame."""
    udp = struct.pack("!HHHH", sport, dport, 8 + payload, 0) + (payload_byte * payload)
    return _wrap_eth_ipv4(17, src, dst, udp)


def build_eth_ipv4_icmp(src: str, dst: str, payload: bytes = b"PINGDATA") -> bytes:
    """Construct a synthetic Ethernet II + IPv4 + ICMP Echo Request frame."""
    icmp = struct.pack("!BBHI", 8, 0, 0, 0) + payload
    return _wrap_eth_ipv4(1, src, dst, icmp)


def build_eth_ipv4_packet(
    proto: int,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    payload_len: int,
) -> bytes:
    """Construct a synthetic Ethernet II + IPv4 packet for TCP (6), UDP (17), or ICMP (1)."""
    if proto == 6:
        return build_eth_ipv4_tcp(src, dst, sport, dport, payload=payload_len)
    if proto == 17:
        return build_eth_ipv4_udp(src, dst, sport, dport, payload=payload_len)
    if proto == 1:
        return build_eth_ipv4_icmp(src, dst, payload=b"P" * payload_len)
    raise ValueError(f"Unsupported IPv4 protocol number: {proto}")


def write_pcap(
    path: Path,
    records: list[tuple[int, int, bytes]],
    *,
    link_type: int = 1,
    endian: str = "<",
    magic: int = 0xA1B2C3D4,
) -> Path:
    """Write classic libpcap (.pcap) global header and packet records to `path`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        f.write(struct.pack(f"{endian}IHHIIII", magic, 2, 4, 0, 0, 65535, link_type))
        for ts_sec, ts_sub, frame in records:
            f.write(struct.pack(f"{endian}IIII", ts_sec, ts_sub, len(frame), len(frame)))
            f.write(frame)
    return path
