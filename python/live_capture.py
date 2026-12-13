"""Milestone 1: Live packet capture abstraction (Npcap ctypes, Windows raw socket, PCAP fallback)."""

from __future__ import annotations

import ctypes
import ctypes.util
import queue
import socket
import struct
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

DEFAULT_MAX_QUEUE_SIZE = 8192


@dataclass(slots=True)
class CapturedPacket:
    """Normalized packet record emitted by live or fallback capture sources."""

    timestamp: float
    packet_size: int
    captured_size: int
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str = "OTHER"
    tcp_flags: int = 0
    syn_flag: int = 0
    ack_flag: int = 0
    rst_flag: int = 0
    fin_flag: int = 0
    psh_flag: int = 0
    urg_flag: int = 0
    truncated: bool = False


def _parse_transport(ip_proto: int, payload: bytes, pkt: CapturedPacket) -> None:
    if ip_proto == 6:
        pkt.protocol = "TCP"
        if len(payload) >= 4:
            pkt.src_port, pkt.dst_port = struct.unpack("!HH", payload[:4])
        if len(payload) >= 14:
            flags = payload[13]
            pkt.tcp_flags = flags
            pkt.fin_flag = 1 if (flags & 0x01) else 0
            pkt.syn_flag = 1 if (flags & 0x02) else 0
            pkt.rst_flag = 1 if (flags & 0x04) else 0
            pkt.psh_flag = 1 if (flags & 0x08) else 0
            pkt.ack_flag = 1 if (flags & 0x10) else 0
            pkt.urg_flag = 1 if (flags & 0x20) else 0
        if len(payload) < 20:
            pkt.truncated = True
    elif ip_proto == 17:
        pkt.protocol = "UDP"
        if len(payload) >= 4:
            pkt.src_port, pkt.dst_port = struct.unpack("!HH", payload[:4])
        if len(payload) < 8:
            pkt.truncated = True
    elif ip_proto in (1, 58):
        pkt.protocol = "ICMP"
        if len(payload) < 4:
            pkt.truncated = True
    else:
        pkt.protocol = "OTHER"


def _parse_ipv4(data: bytes, pkt: CapturedPacket) -> None:
    if len(data) < 20:
        pkt.truncated = True
        return
    ver = data[0] >> 4
    ihl = (data[0] & 0x0F) * 4
    if ver != 4 or ihl < 20 or ihl > len(data):
        pkt.truncated = True
        return
    pkt.src_ip = socket.inet_ntoa(data[12:16])
    pkt.dst_ip = socket.inet_ntoa(data[16:20])
    proto = data[9]
    frag_offset = struct.unpack("!H", data[6:8])[0] & 0x1FFF
    if frag_offset != 0:
        pkt.protocol = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, "OTHER")
        return
    _parse_transport(proto, data[ihl:], pkt)


def _parse_ipv6(data: bytes, pkt: CapturedPacket) -> None:
    if len(data) < 40 or (data[0] >> 4) != 6:
        pkt.truncated = True
        return
    pkt.src_ip = socket.inet_ntop(socket.AF_INET6, data[8:24])
    pkt.dst_ip = socket.inet_ntop(socket.AF_INET6, data[24:40])
    _parse_transport(data[6], data[40:], pkt)


def parse_raw_packet(
    raw_bytes: bytes,
    timestamp: float,
    orig_len: int | None = None,
    link_type: int = 1,
) -> CapturedPacket:
    """Parse Ethernet II, 802.1Q VLAN, or Raw IP bytes into a CapturedPacket."""
    cap_len = len(raw_bytes)
    wire_len = cap_len if orig_len is None else int(orig_len)
    pkt = CapturedPacket(
        timestamp=float(timestamp),
        packet_size=wire_len,
        captured_size=cap_len,
        truncated=cap_len < wire_len,
    )

    if link_type == 1:  # LINKTYPE_ETHERNET
        if cap_len < 14:
            pkt.truncated = True
            return pkt
        offset = 12
        ethertype = struct.unpack("!H", raw_bytes[offset : offset + 2])[0]
        offset += 2
        if ethertype == 0x8100:
            if cap_len < offset + 4:
                pkt.truncated = True
                return pkt
            ethertype = struct.unpack("!H", raw_bytes[offset + 2 : offset + 4])[0]
            offset += 4
        if ethertype == 0x0800:
            _parse_ipv4(raw_bytes[offset:], pkt)
        elif ethertype == 0x86DD:
            _parse_ipv6(raw_bytes[offset:], pkt)
        elif ethertype == 0x0806:
            pkt.protocol = "ARP"
        else:
            pkt.protocol = "OTHER"
    elif link_type in (101, 12):  # LINKTYPE_RAW (IPv4 / IPv6)
        if cap_len == 0:
            pkt.truncated = True
            return pkt
        ver = raw_bytes[0] >> 4
        if ver == 4:
            _parse_ipv4(raw_bytes, pkt)
        elif ver == 6:
            _parse_ipv6(raw_bytes, pkt)
    return pkt


def _load_wpcap_dll() -> ctypes.CDLL | None:
    """Attempt to dynamically load Npcap/WinPcap wpcap.dll on Windows."""
    candidates = [
        r"C:\Windows\System32\Npcap\wpcap.dll",
        r"C:\Windows\System32\wpcap.dll",
        ctypes.util.find_library("wpcap") or "",
    ]
    for path in candidates:
        if not path:
            continue
        try:
            return ctypes.CDLL(path)
        except OSError:
            continue
    return None


def is_windows_admin() -> bool:
    """Check whether the current process has Administrator privileges on Windows."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _test_raw_socket_available() -> bool:
    """Check whether SIO_RCVALL raw IPv4 capture can bind on the primary host IP."""
    try:
        host_ip = socket.gethostbyname(socket.gethostname())
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        try:
            sock.bind((host_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            return True
        finally:
            sock.close()
    except Exception:
        return False


class _PcapIf(ctypes.Structure):
    pass


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint),
]


class _TimeVal(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _PcapPktHdr(ctypes.Structure):
    _fields_ = [("ts", _TimeVal), ("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]


def list_network_interfaces() -> list[dict[str, str]]:
    """List network interfaces via Npcap if installed, else Windows adapter/socket enumeration."""
    wpcap = _load_wpcap_dll()
    if wpcap is not None:
        alldevs = ctypes.POINTER(_PcapIf)()
        errbuf = ctypes.create_string_buffer(256)
        wpcap.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(_PcapIf)), ctypes.c_char_p]
        wpcap.pcap_findalldevs.restype = ctypes.c_int
        wpcap.pcap_freealldevs.argtypes = [ctypes.POINTER(_PcapIf)]
        if wpcap.pcap_findalldevs(ctypes.byref(alldevs), errbuf) == 0:
            items: list[dict[str, str]] = []
            cur = alldevs
            while cur:
                node = cur.contents
                items.append(
                    {
                        "name": node.name.decode("utf-8", errors="replace") if node.name else "",
                        "description": node.description.decode("utf-8", errors="replace") if node.description else "",
                        "backend": "npcap",
                    }
                )
                cur = node.next
            wpcap.pcap_freealldevs(alldevs)
            if items:
                return items

    # Fast stdlib IPv4 interface enumeration (avoids slow PowerShell subprocess calls)
    adapters: list[dict[str, str]] = []
    seen_ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = str(info[4][0])
            if ip and ip not in seen_ips:
                seen_ips.add(ip)
                adapters.append({"name": f"iface_{len(adapters)}", "ip": ip, "backend": "socket_enum"})
    except OSError:
        pass

    if not adapters:
        adapters.append({"name": "default", "ip": "127.0.0.1", "backend": "socket_fallback"})
    return adapters


def probe_capture_capabilities() -> dict:
    """Inspect Npcap, Windows raw socket privileges, and available interfaces."""
    npcap_ok = _load_wpcap_dll() is not None
    admin_ok = is_windows_admin()
    raw_ok = _test_raw_socket_available() if admin_ok else False

    if npcap_ok:
        mode = "npcap_live"
    elif raw_ok:
        mode = "raw_socket_live"
    else:
        mode = "fallback_pcap_stream"

    return {
        "npcap_installed": npcap_ok,
        "is_admin": admin_ok,
        "raw_socket_available": raw_ok,
        "recommended_mode": mode,
        "interfaces": list_network_interfaces(),
    }


class BaseCaptureSource:
    """Bounded-queue capture source with graceful shutdown and error recovery counters."""

    mode_name: str = "base"

    def __init__(self, max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE) -> None:
        if max_queue_size <= 0:
            raise ValueError("max_queue_size must be positive.")
        self._queue: queue.Queue[CapturedPacket] = queue.Queue(maxsize=max_queue_size)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.packets_captured = 0
        self.packets_dropped = 0
        self.capture_errors = 0
        self.recoveries = 0
        self.last_error: str | None = None

    def _enqueue(self, pkt: CapturedPacket) -> None:
        if self._queue.full():
            try:
                self._queue.get_nowait()  # Drop oldest packet to prevent unbounded RAM growth
                self.packets_dropped += 1
            except queue.Empty:
                pass
        try:
            self._queue.put_nowait(pkt)
            self.packets_captured += 1
        except queue.Full:
            self.packets_dropped += 1

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name=f"capture-{self.mode_name}", daemon=True)
        self._thread.start()

    def _run_loop(self) -> None:
        raise NotImplementedError

    def read_packet(self, timeout: float = 0.25) -> CapturedPacket | None:
        try:
            return self._queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self, join_timeout: float = 3.0) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=join_timeout)

    def stats(self) -> dict:
        return {
            "mode": self.mode_name,
            "running": self.is_running(),
            "queue_size": self._queue.qsize(),
            "queue_capacity": self._queue.maxsize,
            "packets_captured": self.packets_captured,
            "packets_dropped": self.packets_dropped,
            "capture_errors": self.capture_errors,
            "recoveries": self.recoveries,
            "last_error": self.last_error,
        }


class NpcapCaptureSource(BaseCaptureSource):
    """Live packet capture using Npcap wpcap.dll via ctypes."""

    mode_name = "npcap_live"

    def __init__(
        self,
        interface: str | None = None,
        snaplen: int = 65535,
        promiscuous: bool = True,
        read_timeout_ms: int = 250,
        max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE,
    ) -> None:
        super().__init__(max_queue_size=max_queue_size)
        self.wpcap = _load_wpcap_dll()
        if self.wpcap is None:
            raise RuntimeError("Npcap wpcap.dll is not installed on this system.")
        self.interface = interface
        self.snaplen = snaplen
        self.promiscuous = 1 if promiscuous else 0
        self.read_timeout_ms = read_timeout_ms
        self._handle = None

        self.wpcap.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
        self.wpcap.pcap_open_live.restype = ctypes.c_void_p
        self.wpcap.pcap_next_ex.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(_PcapPktHdr)),
            ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
        ]
        self.wpcap.pcap_next_ex.restype = ctypes.c_int
        self.wpcap.pcap_datalink.argtypes = [ctypes.c_void_p]
        self.wpcap.pcap_datalink.restype = ctypes.c_int
        self.wpcap.pcap_close.argtypes = [ctypes.c_void_p]
        self.wpcap.pcap_breakloop.argtypes = [ctypes.c_void_p]

    def _resolve_interface(self) -> bytes:
        if self.interface:
            return self.interface.encode("utf-8")
        devs = list_network_interfaces()
        npcap_devs = [d for d in devs if d.get("backend") == "npcap" and d.get("name")]
        if not npcap_devs:
            raise RuntimeError("No Npcap capture interfaces found.")
        return npcap_devs[0]["name"].encode("utf-8")

    def _run_loop(self) -> None:
        errbuf = ctypes.create_string_buffer(256)
        iface_bytes = self._resolve_interface()
        backoff = 0.2
        while not self._stop_event.is_set():
            handle = self.wpcap.pcap_open_live(iface_bytes, self.snaplen, self.promiscuous, self.read_timeout_ms, errbuf)
            if not handle:
                self.capture_errors += 1
                self.last_error = errbuf.value.decode("utf-8", errors="replace")
                self._stop_event.wait(backoff)
                backoff = min(backoff * 2.0, 2.0)
                continue

            self._handle = handle
            link_type = int(self.wpcap.pcap_datalink(handle))
            pkt_hdr = ctypes.POINTER(_PcapPktHdr)()
            pkt_data = ctypes.POINTER(ctypes.c_ubyte)()
            try:
                while not self._stop_event.is_set():
                    rc = self.wpcap.pcap_next_ex(handle, ctypes.byref(pkt_hdr), ctypes.byref(pkt_data))
                    if rc == 1:
                        hdr = pkt_hdr.contents
                        raw = ctypes.string_at(pkt_data, hdr.caplen)
                        ts = float(hdr.ts.tv_sec) + float(hdr.ts.tv_usec) / 1e6
                        self._enqueue(parse_raw_packet(raw, ts, orig_len=hdr.len, link_type=link_type))
                        backoff = 0.2
                    elif rc == 0:
                        continue  # Timeout
                    else:
                        self.capture_errors += 1
                        self.last_error = f"pcap_next_ex returned {rc}"
                        break
            finally:
                self.wpcap.pcap_close(handle)
                self._handle = None
            if not self._stop_event.is_set():
                self.recoveries += 1
                self._stop_event.wait(backoff)

    def stop(self, join_timeout: float = 3.0) -> None:
        self._stop_event.set()
        if self._handle:
            try:
                self.wpcap.pcap_breakloop(self._handle)
            except Exception:
                pass
        super().stop(join_timeout=join_timeout)


class WindowsRawSocketCaptureSource(BaseCaptureSource):
    """Live IPv4 packet capture using Windows SOCK_RAW + SIO_RCVALL (requires Administrator)."""

    mode_name = "raw_socket_live"

    def __init__(self, bind_ip: str | None = None, max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE) -> None:
        super().__init__(max_queue_size=max_queue_size)
        self.bind_ip = bind_ip or socket.gethostbyname(socket.gethostname())
        if not is_windows_admin():
            raise PermissionError("Windows raw socket capture (SIO_RCVALL) requires Administrator privileges.")

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            sock: socket.socket | None = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                sock.bind((self.bind_ip, 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                sock.settimeout(0.25)
                while not self._stop_event.is_set():
                    try:
                        raw, _ = sock.recvfrom(65535)
                        self._enqueue(parse_raw_packet(raw, time.time(), orig_len=len(raw), link_type=101))
                    except socket.timeout:
                        continue
            except Exception as exc:
                self.capture_errors += 1
                self.last_error = str(exc)
                if not self._stop_event.is_set():
                    self.recoveries += 1
                    self._stop_event.wait(0.5)
            finally:
                if sock is not None:
                    try:
                        sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                    except Exception:
                        pass
                    sock.close()


def iter_pcap_packets(pcap_path: Path) -> Iterator[CapturedPacket]:
    """Stream packets sequentially from a classic .pcap file with bounded memory."""
    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    with pcap_path.open("rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            raise ValueError("Invalid or empty file: missing 24-byte PCAP global header.")
        magic_le = struct.unpack("<I", gh[:4])[0]
        if magic_le == 0x0A0D0D0A:
            raise ValueError("PCAPNG is not supported; provide a classic .pcap file.")
        if magic_le == 0xA1B2C3D4:
            endian, nano = "<", False
        elif magic_le == 0xD4C3B2A1:
            endian, nano = ">", False
        elif magic_le == 0xA1B23C4D:
            endian, nano = "<", True
        elif magic_le == 0x4D3CB2A1:
            endian, nano = ">", True
        else:
            raise ValueError("Invalid PCAP magic number.")

        _, ver_maj, ver_min, _, _, _, link_type = struct.unpack(f"{endian}IHHIIII", gh)
        if ver_maj != 2 or ver_min != 4:
            raise ValueError("Unsupported PCAP version (expected 2.4).")

        divisor = 1e9 if nano else 1e6
        while True:
            ph = f.read(16)
            if not ph or len(ph) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", ph)
            if incl_len > 1024 * 1024:
                raise ValueError("Corrupted packet header: captured length exceeds safety limit.")
            payload = f.read(incl_len)
            ts = float(ts_sec) + float(ts_sub) / divisor
            pkt = parse_raw_packet(payload, ts, orig_len=orig_len, link_type=link_type)
            if len(payload) < incl_len:
                pkt.truncated = True
                yield pkt
                break
            yield pkt


class PcapReplayStreamSource(BaseCaptureSource):
    """Fallback streaming source that replays a .pcap recording through the bounded capture queue."""

    mode_name = "fallback_pcap_stream"

    def __init__(
        self,
        pcap_path: Path,
        *,
        realtime_pacing: bool = False,
        max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE,
        simulate_transient_error_once: bool = False,
    ) -> None:
        super().__init__(max_queue_size=max_queue_size)
        self.pcap_path = Path(pcap_path)
        self.realtime_pacing = realtime_pacing
        self.simulate_transient_error_once = simulate_transient_error_once
        self.eof_reached = False

    def _run_loop(self) -> None:
        injected_error = False
        while not self._stop_event.is_set() and not self.eof_reached:
            try:
                if self.simulate_transient_error_once and not injected_error:
                    injected_error = True
                    raise OSError("Simulated transient capture interruption")

                prev_ts: float | None = None
                for pkt in iter_pcap_packets(self.pcap_path):
                    if self._stop_event.is_set():
                        break
                    if self.realtime_pacing and prev_ts is not None:
                        delta = max(0.0, min(pkt.timestamp - prev_ts, 1.0))
                        if delta > 0.0:
                            self._stop_event.wait(delta)
                    prev_ts = pkt.timestamp
                    self._enqueue(pkt)
                self.eof_reached = True
            except Exception as exc:
                self.capture_errors += 1
                self.last_error = str(exc)
                if not self._stop_event.is_set():
                    self.recoveries += 1
                    self._stop_event.wait(0.05)


def select_capture_source(
    *,
    interface: str | None = None,
    fallback_pcap: Path | None = None,
    realtime_pacing: bool = False,
    max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE,
) -> BaseCaptureSource:
    """Select live Npcap -> live Windows raw socket -> fallback PCAP replay stream."""
    caps = probe_capture_capabilities()
    if caps["npcap_installed"]:
        return NpcapCaptureSource(interface=interface, max_queue_size=max_queue_size)
    if caps["raw_socket_available"]:
        return WindowsRawSocketCaptureSource(bind_ip=interface, max_queue_size=max_queue_size)
    if fallback_pcap is not None:
        return PcapReplayStreamSource(
            fallback_pcap,
            realtime_pacing=realtime_pacing,
            max_queue_size=max_queue_size,
        )
    raise RuntimeError(
        "Live capture unavailable: Npcap (wpcap.dll) is not installed and Windows raw sockets "
        "require Administrator privileges. Provide --fallback-pcap <file.pcap> for fallback streaming."
    )
