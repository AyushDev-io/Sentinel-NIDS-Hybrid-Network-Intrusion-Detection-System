import csv
import json
import socket
import struct
import subprocess
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
ANALYZER_EXE = ROOT_DIR / "build" / "pcap_analyzer.exe"


def make_eth(ethertype: int, payload: bytes) -> bytes:
    return b"\x00" * 12 + struct.pack("!H", ethertype) + payload


def make_vlan_eth(vlan_id: int, ethertype: int, payload: bytes) -> bytes:
    return b"\x00" * 12 + struct.pack("!HHH", 0x8100, vlan_id, ethertype) + payload


def make_ipv4(proto: int, src: str, dst: str, payload: bytes, frag_offset: int = 0) -> bytes:
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        1,
        frag_offset & 0x1FFF,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return hdr + payload


def make_ipv6(next_hdr: int, src: str, dst: str, payload: bytes) -> bytes:
    hdr = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        len(payload),
        next_hdr,
        64,
        socket.inet_pton(socket.AF_INET6, src),
        socket.inet_pton(socket.AF_INET6, dst),
    )
    return hdr + payload


def make_tcp(sport: int, dport: int) -> bytes:
    return struct.pack("!HHIIHHHH", sport, dport, 1, 0, 0x5010, 65535, 0, 0)


def make_udp(sport: int, dport: int) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8, 0)


def make_icmp() -> bytes:
    return struct.pack("!BBHI", 8, 0, 0, 0)


def write_pcap(path: Path, packets: list[tuple[int, int, bytes]], link_type: int = 1,
               endian: str = "<", magic: int = 0xA1B2C3D4) -> None:
    with path.open("wb") as f:
        f.write(struct.pack(f"{endian}IHHIIII", magic, 2, 4, 0, 0, 65535, link_type))
        for ts_sec, ts_sub, data in packets:
            f.write(struct.pack(f"{endian}IIII", ts_sec, ts_sub, len(data), len(data)))
            f.write(data)


def run_analyzer(pcap_path: Path, out_dir: Path) -> subprocess.CompletedProcess:
    assert ANALYZER_EXE.exists(), f"Missing executable: {ANALYZER_EXE}"
    return subprocess.run(
        [str(ANALYZER_EXE), str(pcap_path), str(out_dir)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_valid_pcap_and_statistics(tmp_path: Path) -> None:
    pcap = tmp_path / "mixed.pcap"
    out_dir = tmp_path / "out"
    packets = [
        (1700000000, 100000, make_eth(0x0800, make_ipv4(6, "192.168.1.10", "10.0.0.5", make_tcp(50000, 443)))),
        (1700000001, 100000, make_eth(0x0800, make_ipv4(17, "192.168.1.10", "8.8.8.8", make_udp(53000, 53)))),
        (1700000002, 100000, make_eth(0x0800, make_ipv4(1, "192.168.1.20", "192.168.1.1", make_icmp()))),
        (1700000003, 100000, make_eth(0x0806, b"\x00" * 28)),  # ARP -> Other
        (1700000004, 100000, make_vlan_eth(10, 0x86DD, make_ipv6(6, "2001:db8::1", "2001:db8::2", make_tcp(1234, 80)))),
        (1700000005, 100000, make_eth(0x0800, make_ipv4(89, "10.0.0.1", "10.0.0.2", b"\x00" * 12))),  # OSPF -> Other
    ]
    write_pcap(pcap, packets)

    res = run_analyzer(pcap, out_dir)
    assert res.returncode == 0, res.stderr

    csv_rows = list(csv.DictReader((out_dir / "packets.csv").open()))
    summary = json.loads((out_dir / "traffic_summary.json").read_text())

    expected_bytes = sum(len(p[2]) for p in packets)
    assert len(csv_rows) == 6
    assert summary["total_packets"] == 6
    assert summary["total_bytes"] == expected_bytes
    assert summary["average_packet_size"] == pytest.approx(expected_bytes / 6, rel=1e-3)
    assert summary["tcp_packets"] == 2
    assert summary["udp_packets"] == 1
    assert summary["icmp_packets"] == 1
    assert summary["other_packets"] == 2
    assert summary["unique_src_ips"] == 4
    assert summary["unique_dst_ips"] == 5
    assert summary["duration_seconds"] == pytest.approx(5.0, abs=1e-6)
    assert summary["packets_per_second"] == pytest.approx(6 / 5.0, rel=1e-4)
    assert summary["truncated_eof"] is False

    assert csv_rows[0]["src_port"] == "50000"
    assert csv_rows[0]["dst_port"] == "443"
    assert csv_rows[2]["src_port"] == ""
    assert csv_rows[3]["src_ip"] == ""
    assert csv_rows[4]["protocol"] == "TCP"
    assert csv_rows[4]["src_ip"] == "2001:db8:0:0:0:0:0:1"


def test_big_endian_and_nanosecond_pcap(tmp_path: Path) -> None:
    pcap = tmp_path / "be_nano.pcap"
    out_dir = tmp_path / "out"
    packets = [
        (1700000010, 500_000_000, make_eth(0x0800, make_ipv4(17, "1.1.1.1", "2.2.2.2", make_udp(1000, 2000)))),
    ]
    write_pcap(pcap, packets, endian=">", magic=0xA1B23C4D)

    res = run_analyzer(pcap, out_dir)
    assert res.returncode == 0, res.stderr

    rows = list(csv.DictReader((out_dir / "packets.csv").open()))
    summary = json.loads((out_dir / "traffic_summary.json").read_text())
    assert len(rows) == 1
    assert rows[0]["timestamp"] == "1700000010.500000"
    assert summary["duration_seconds"] == 0.0
    assert summary["packets_per_second"] == 0.0


def test_invalid_file_path(tmp_path: Path) -> None:
    res = run_analyzer(tmp_path / "missing.pcap", tmp_path / "out")
    assert res.returncode != 0
    assert "Failed to open PCAP file" in res.stderr


def test_empty_valid_recording(tmp_path: Path) -> None:
    pcap = tmp_path / "empty.pcap"
    out_dir = tmp_path / "out"
    write_pcap(pcap, [])

    res = run_analyzer(pcap, out_dir)
    assert res.returncode == 0, res.stderr

    rows = list(csv.DictReader((out_dir / "packets.csv").open()))
    summary = json.loads((out_dir / "traffic_summary.json").read_text())
    assert rows == []
    assert summary["total_packets"] == 0
    assert summary["total_bytes"] == 0
    assert summary["average_packet_size"] == 0.0
    assert summary["packets_per_second"] == 0.0


def test_zero_byte_and_pcapng_rejected(tmp_path: Path) -> None:
    zero = tmp_path / "zero.pcap"
    zero.write_bytes(b"")
    res_zero = run_analyzer(zero, tmp_path / "out_zero")
    assert res_zero.returncode != 0

    pcapng = tmp_path / "sample.pcapng"
    pcapng.write_bytes(struct.pack("<I", 0x0A0D0D0A) + b"\x00" * 24)
    res_ng = run_analyzer(pcapng, tmp_path / "out_ng")
    assert res_ng.returncode != 0
    assert "PCAPNG" in res_ng.stderr


def test_unsupported_link_type(tmp_path: Path) -> None:
    pcap = tmp_path / "unsupported_link.pcap"
    out_dir = tmp_path / "out"
    write_pcap(pcap, [(1700000000, 0, b"\x01\x02\x03\x04" * 5)], link_type=999)

    res = run_analyzer(pcap, out_dir)
    assert res.returncode == 0, res.stderr
    rows = list(csv.DictReader((out_dir / "packets.csv").open()))
    assert rows[0]["protocol"] == "OTHER"
    assert rows[0]["src_ip"] == ""
    assert rows[0]["dst_ip"] == ""


def test_missing_transport_headers_and_fragment(tmp_path: Path) -> None:
    pcap = tmp_path / "missing_l4.pcap"
    out_dir = tmp_path / "out"
    packets = [
        # Truncated TCP payload (only 2 bytes after IPv4 header)
        (1700000000, 0, make_eth(0x0800, make_ipv4(6, "10.1.1.1", "10.1.1.2", b"\xAA\xBB"))),
        # Non-first IPv4 fragment (frag_offset != 0): L4 header absent
        (1700000001, 0, make_eth(0x0800, make_ipv4(17, "10.1.1.1", "10.1.1.2", b"\x00" * 8, frag_offset=8))),
    ]
    write_pcap(pcap, packets)

    res = run_analyzer(pcap, out_dir)
    assert res.returncode == 0, res.stderr
    rows = list(csv.DictReader((out_dir / "packets.csv").open()))
    assert rows[0]["protocol"] == "TCP"
    assert rows[0]["src_port"] == ""
    assert rows[0]["truncated"] == "true"
    assert rows[1]["protocol"] == "UDP"
    assert rows[1]["src_port"] == ""
    assert rows[1]["truncated"] == "false"


def test_truncated_eof_and_corrupt_length(tmp_path: Path) -> None:
    pcap = tmp_path / "truncated_eof.pcap"
    out_dir = tmp_path / "out"
    valid_pkt = make_eth(0x0800, make_ipv4(6, "192.168.0.1", "192.168.0.2", make_tcp(80, 12345)))
    write_pcap(pcap, [(1700000000, 0, valid_pkt), (1700000001, 0, valid_pkt)])
    # Chop off the last 20 bytes of the second packet
    raw = pcap.read_bytes()
    pcap.write_bytes(raw[:-20])

    res = run_analyzer(pcap, out_dir)
    assert res.returncode == 0, res.stderr
    summary = json.loads((out_dir / "traffic_summary.json").read_text())
    rows = list(csv.DictReader((out_dir / "packets.csv").open()))
    assert summary["total_packets"] == 2
    assert summary["truncated_eof"] is True
    assert rows[1]["truncated"] == "true"

    # Corrupt incl_len exceeding safety cap
    corrupt = tmp_path / "corrupt_len.pcap"
    corrupt.write_bytes(
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + struct.pack("<IIII", 1700000000, 0, 50_000_000, 50_000_000)
    )
    res_corrupt = run_analyzer(corrupt, tmp_path / "out_corrupt")
    assert res_corrupt.returncode != 0
    assert "safety limit" in res_corrupt.stderr


def _make_tcp_flags(sport: int, dport: int, flags: int) -> bytes:
    return struct.pack("!HHIIHHHH", sport, dport, 1, 0, (5 << 12) | flags, 65535, 0, 0)


def test_cpp_schema_v2_tcp_flags_and_direction(tmp_path: Path) -> None:
    pcap = tmp_path / "flags_v2.pcap"
    out_dir = tmp_path / "out_v2"
    packets = [
        (1700000000, 1000, make_eth(0x0800, make_ipv4(6, "192.168.1.10", "10.0.0.5", _make_tcp_flags(50000, 80, 0x02)))),  # SYN fwd
        (1700000000, 2000, make_eth(0x0800, make_ipv4(6, "10.0.0.5", "192.168.1.10", _make_tcp_flags(80, 50000, 0x12)))),  # SYN+ACK bwd
        (1700000000, 3000, make_eth(0x0800, make_ipv4(6, "192.168.1.10", "10.0.0.5", _make_tcp_flags(50000, 80, 0x19)))),  # FIN+PSH+ACK fwd
        (1700000001, 1000, make_eth(0x0800, make_ipv4(17, "192.168.1.10", "8.8.8.8", make_udp(53000, 53)))),
    ]
    write_pcap(pcap, packets)

    res = subprocess.run(
        [str(ANALYZER_EXE), str(pcap), str(out_dir), "--schema", "v2"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    rows = list(csv.DictReader((out_dir / "packets.csv").open()))
    assert len(rows) == 4
    assert rows[0]["syn_flag"] == "1" and rows[0]["ack_flag"] == "0" and rows[0]["direction"] == "fwd"
    assert rows[1]["syn_flag"] == "1" and rows[1]["ack_flag"] == "1" and rows[1]["direction"] == "bwd"
    assert rows[2]["fin_flag"] == "1" and rows[2]["psh_flag"] == "1" and rows[2]["ack_flag"] == "1" and rows[2]["direction"] == "fwd"
    assert rows[3]["tcp_flags"] == "" and rows[3]["direction"] == "fwd"

    # Reject invalid schema name cleanly
    bad = subprocess.run(
        [str(ANALYZER_EXE), str(pcap), str(out_dir), "--schema", "v99"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode != 0


def test_cpp_probe_npcap_flag() -> None:
    res = subprocess.run([str(ANALYZER_EXE), "--probe-npcap"], capture_output=True, text=True, check=False)
    assert res.returncode in (0, 2)
    assert "Npcap runtime" in res.stdout
