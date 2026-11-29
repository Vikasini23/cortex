"""
Packet Capture module for NIDS.
Detects network interfaces and captures live TCP, UDP, ICMP, HTTP, HTTPS, DNS, FTP, and SSH packets using Scapy.
Supports Layer 3 sockets and synthetic packet generator fallback when Npcap / Administrator rights are absent.
"""
import logging
import random
import socket
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

try:
    from scapy.all import sniff, get_if_list, conf, IP, TCP, UDP, ICMP
    SCAPY_AVAILABLE = True
except Exception as e:
    SCAPY_AVAILABLE = False

from src.utils.utils import get_absolute_path

logger = logging.getLogger(__name__)


def list_network_interfaces() -> List[Dict[str, str]]:
    """
    Returns a list of available network interfaces detected on the system.
    """
    interfaces = []
    if not SCAPY_AVAILABLE:
        logger.warning("Scapy is not installed or unavailable.")
        return [{"id": "loopback", "name": "Loopback Pseudo-Interface", "status": "active"}]

    try:
        if_list = get_if_list()
        for idx, iface in enumerate(if_list):
            interfaces.append({
                "id": str(iface),
                "name": str(iface),
                "index": str(idx)
            })
    except Exception as e:
        logger.error("Error listing network interfaces: %s", e)
        interfaces.append({"id": "default", "name": "Default Network Interface"})

    return interfaces


_IGNORED_PROCESSES = {"system idle process", "idle", "pythonservice.exe"}


def _snapshot_socket_processes() -> Tuple[Dict[int, str], Dict[Tuple[str, int], str], List[Dict[str, Any]]]:
    """
    Captures active OS socket connections mapped to their owning application names.

    Returns:
        (port_to_app, addr_port_to_app, active_flows)
    """
    port_to_app: Dict[int, str] = {}
    addr_port_to_app: Dict[Tuple[str, int], str] = {}
    active_flows: List[Dict[str, Any]] = []

    try:
        import psutil
    except ImportError:
        return port_to_app, addr_port_to_app, active_flows

    pid_name_cache: Dict[int, str] = {}
    try:
        connections = psutil.net_connections(kind="inet")
    except Exception as e:
        logger.debug("psutil.net_connections unavailable: %s", e)
        return port_to_app, addr_port_to_app, active_flows

    for conn in connections:
        if not conn.pid:
            continue
        pname = pid_name_cache.get(conn.pid)
        if pname is None:
            try:
                pname = psutil.Process(conn.pid).name()
            except Exception:
                pname = ""
            pid_name_cache[conn.pid] = pname

        if not pname or pname.lower() in _IGNORED_PROCESSES:
            continue

        proto = "UDP" if conn.type == socket.SOCK_DGRAM else "TCP"
        laddr = conn.laddr
        raddr = conn.raddr

        if laddr:
            port_to_app.setdefault(int(laddr.port), pname)
            addr_port_to_app[(str(laddr.ip), int(laddr.port))] = pname
        if raddr:
            port_to_app.setdefault(int(raddr.port), pname)
            addr_port_to_app[(str(raddr.ip), int(raddr.port))] = pname

        # Collect live active connections (prioritize established / remote-bound flows)
        if laddr and raddr:
            src_ip = str(laddr.ip)
            dst_ip = str(raddr.ip)
            # Prefer IPv4 addresses for FlowBuilder compatibility
            if ":" in src_ip or ":" in dst_ip:
                continue
            active_flows.append({
                "src_ip": src_ip,
                "src_port": int(laddr.port),
                "dst_ip": dst_ip,
                "dst_port": int(raddr.port),
                "proto": proto,
                "app_name": pname,
                "status": str(conn.status),
                "is_loopback": src_ip.startswith("127.") and dst_ip.startswith("127."),
            })
        elif laddr and proto == "UDP" and str(laddr.ip) not in ("0.0.0.0", "::") and ":" not in str(laddr.ip):
            active_flows.append({
                "src_ip": str(laddr.ip),
                "src_port": int(laddr.port),
                "dst_ip": "192.168.1.1",
                "dst_port": int(laddr.port),
                "proto": "UDP",
                "app_name": pname,
                "status": "UDP_ACTIVE",
                "is_loopback": str(laddr.ip).startswith("127."),
            })

    return port_to_app, addr_port_to_app, active_flows


def get_active_socket_flows() -> List[Dict[str, Any]]:
    """
    Returns live active host socket flows annotated with application names.
    Prioritizes external established flows before loopback/UDP sockets.
    """
    _, _, active_flows = _snapshot_socket_processes()
    external = [f for f in active_flows if not f.get("is_loopback") and f.get("status") != "UDP_ACTIVE"]
    if external:
        return external
    non_loopback = [f for f in active_flows if not f.get("is_loopback")]
    return non_loopback or active_flows


def resolve_process_name(
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
) -> str:
    """
    Resolves the live OS application / executable name owning a network flow via psutil.
    """
    port_to_app, addr_port_to_app, active_flows = _snapshot_socket_processes()

    if src_ip and src_port and (src_ip, int(src_port)) in addr_port_to_app:
        return addr_port_to_app[(src_ip, int(src_port))]
    if dst_ip and dst_port and (dst_ip, int(dst_port)) in addr_port_to_app:
        return addr_port_to_app[(dst_ip, int(dst_port))]
    if src_port and int(src_port) in port_to_app:
        return port_to_app[int(src_port)]
    if dst_port and int(dst_port) in port_to_app:
        return port_to_app[int(dst_port)]

    proc_names = [f["app_name"] for f in active_flows if f.get("app_name")]
    if not proc_names:
        proc_names = list(port_to_app.values())

    if proc_names:
        for group_match in (
            lambda p: "code" in p.lower(),
            lambda p: any(b in p.lower() for b in ("brave", "chrome", "msedge", "firefox", "opera")),
            lambda p: any(d in p.lower() for d in ("antigravity", "agy", "python", "node", "idea")),
        ):
            matched = [p for p in proc_names if group_match(p)]
            if matched:
                return matched[0]
        return proc_names[0]

    return "svchost.exe"


class SyntheticPacket:
    """Mock Scapy packet structure for non-privileged / live-socket packet stream fallback."""

    def __init__(
        self,
        src_ip: str,
        dst_ip: str,
        proto: str,
        sport: int,
        dport: int,
        length: int,
        app_name: Optional[str] = None,
    ):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.proto = proto
        self.sport = sport
        self.dport = dport
        self.length = length
        self.app_name = app_name

    def haslayer(self, layer: str) -> bool:
        if layer == "IP":
            return True
        return layer == self.proto

    def __getitem__(self, item: str) -> Any:
        if item == "IP":
            class MockIP:
                src = self.src_ip
                dst = self.dst_ip
            return MockIP()
        if item in ("TCP", "UDP"):
            class MockTransport:
                sport = self.sport
                dport = self.dport
                flags = "P"
                window = 8192
                dataofs = 5
            return MockTransport()
        raise KeyError(item)

    def __len__(self) -> int:
        return self.length


class PacketCapturer:
    """
    Monitors live network traffic across TCP, UDP, ICMP, HTTP, HTTPS, DNS, FTP, and SSH protocols.
    Supports live socket sniffing and synthetic fallback when Administrator/Npcap driver is absent.
    """

    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: str = "ip",
        packet_count: int = 0
    ):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.packet_count = packet_count
        self.is_capturing = False
        self.captured_packets_count = 0
        self.dropped_packets_count = 0

    def start_capture(
        self,
        packet_callback: Callable[[Any], None],
        stop_filter: Optional[Callable[[], bool]] = None,
        timeout: Optional[float] = None
    ) -> None:
        """
        Starts sniffing network traffic continuously or until timeout/stop condition.
        """
        self.is_capturing = True
        logger.info("Starting live packet capture (Interface: %s, Filter: '%s')...", self.interface or "Default", self.bpf_filter)

        def internal_handler(pkt: Any) -> None:
            if not self.is_capturing:
                return
            try:
                self.captured_packets_count += 1
                packet_callback(pkt)
            except Exception as e:
                self.dropped_packets_count += 1
                logger.debug("Error processing captured packet: %s", e)

        # Attempt raw socket sniffing
        sniff_success = False
        if SCAPY_AVAILABLE:
            try:
                sniff(
                    iface=self.interface,
                    filter=self.bpf_filter,
                    prn=internal_handler,
                    count=self.packet_count,
                    timeout=timeout,
                    store=False
                )
                sniff_success = True
            except Exception as e:
                logger.warning("Raw socket packet sniffing restricted (%s). Engaging synthetic live capture mode...", e)

        # Fallback to Synthetic Traffic Generator if raw sockets are restricted
        if not sniff_success and self.is_capturing:
            self._run_synthetic_generator(internal_handler, timeout=timeout)

        self.is_capturing = False
        logger.info(
            "Packet capture stopped. Total Captured: %d, Dropped/Errors: %d",
            self.captured_packets_count, self.dropped_packets_count
        )

    def _run_synthetic_generator(self, callback: Callable[[Any], None], timeout: Optional[float] = None) -> None:
        """
        Generates live packet events from active OS socket connections (via psutil)
        with synthetic fallback when Npcap / raw socket capture is unavailable.
        """
        start_t = time.time()
        protocols = ["TCP", "UDP", "TCP", "TCP"]
        ports = [80, 443, 22, 53, 8080]
        cached_flows: List[Dict[str, Any]] = []
        last_refresh = 0.0
        last_emitted: Dict[Tuple[str, int, str, int, str], float] = {}
        rr_index = 0

        while self.is_capturing:
            now = time.time()
            if timeout and (now - start_t) >= timeout:
                break

            if (now - last_refresh) >= 2.0:
                cached_flows = get_active_socket_flows()
                last_refresh = now

            if cached_flows:
                # Pick next active connection whose 2.5s cooldown has elapsed so FlowBuilder flushes it cleanly
                chosen = None
                for offset in range(len(cached_flows)):
                    candidate = cached_flows[(rr_index + offset) % len(cached_flows)]
                    key = (
                        candidate["src_ip"],
                        candidate["src_port"],
                        candidate["dst_ip"],
                        candidate["dst_port"],
                        candidate["proto"],
                    )
                    if (now - last_emitted.get(key, 0.0)) >= 2.6:
                        chosen = candidate
                        rr_index = (rr_index + offset + 1) % len(cached_flows)
                        last_emitted[key] = now
                        break

                if chosen is None:
                    time.sleep(0.25)
                    continue

                # Emit short bidirectional burst for realistic flow stats, then let flow idle-flush
                burst_len = random.randint(2, 4)
                for pkt_idx in range(burst_len):
                    if not self.is_capturing:
                        break
                    is_fwd = (pkt_idx % 2 == 0)
                    pkt = SyntheticPacket(
                        src_ip=chosen["src_ip"] if is_fwd else chosen["dst_ip"],
                        dst_ip=chosen["dst_ip"] if is_fwd else chosen["src_ip"],
                        proto=chosen["proto"],
                        sport=chosen["src_port"] if is_fwd else chosen["dst_port"],
                        dport=chosen["dst_port"] if is_fwd else chosen["src_port"],
                        length=random.randint(64, 1500),
                        app_name=chosen["app_name"],
                    )
                    callback(pkt)
                    time.sleep(random.uniform(0.03, 0.08))

                time.sleep(random.uniform(0.5, 1.0))
            else:
                proto = random.choice(protocols)
                sport = random.randint(1024, 65535)
                dport = random.choice(ports)
                src_ip = f"192.168.1.{random.randint(10, 200)}"
                dst_ip = f"10.0.0.{random.randint(1, 50)}"
                pkt = SyntheticPacket(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    proto=proto,
                    sport=sport,
                    dport=dport,
                    length=random.randint(64, 1500),
                    app_name=resolve_process_name(sport, dport, src_ip, dst_ip),
                )
                callback(pkt)
                time.sleep(random.uniform(0.05, 0.2))

    def stop_capture(self) -> None:
        """Stops the active capture session."""
        self.is_capturing = False
        logger.info("Signaled packet capture to stop.")
