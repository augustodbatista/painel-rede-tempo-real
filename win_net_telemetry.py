"""Fast native Windows network telemetry via iphlpapi.dll (no admin/Npcap required)."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import socket
import struct
import threading
import time
from typing import Any

iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

AF_INET = 2
AF_INET6 = 23

TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1

IF_MAX_STRING_SIZE = 256
IF_MAX_PHYS_ADDRESS_LENGTH = 32

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

TCP_STATES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

OPER_STATUS = {
    1: "Up",
    2: "Down",
    3: "Testing",
    4: "Unknown",
    5: "Dormant",
    6: "NotPresent",
    7: "LowerLayerDown",
}

NEIGHBOR_STATES = {
    0: "Unreachable",
    1: "Incomplete",
    2: "Probe",
    3: "Delay",
    4: "Stale",
    5: "Reachable",
    6: "Permanent",
}


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.ULONG),
        ("Data2", wintypes.USHORT),
        ("Data3", wintypes.USHORT),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class MIB_IF_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", wintypes.ULONG),
        ("InterfaceGuid", GUID),
        ("Alias", wintypes.WCHAR * (IF_MAX_STRING_SIZE + 1)),
        ("Description", wintypes.WCHAR * (IF_MAX_STRING_SIZE + 1)),
        ("PhysicalAddressLength", wintypes.ULONG),
        ("PhysicalAddress", ctypes.c_ubyte * IF_MAX_PHYS_ADDRESS_LENGTH),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * IF_MAX_PHYS_ADDRESS_LENGTH),
        ("Mtu", wintypes.ULONG),
        ("Type", wintypes.ULONG),
        ("TunnelType", ctypes.c_int),
        ("MediaType", ctypes.c_int),
        ("PhysicalMediumType", ctypes.c_int),
        ("AccessType", ctypes.c_int),
        ("DirectionType", ctypes.c_int),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", ctypes.c_int),
        ("AdminStatus", ctypes.c_int),
        ("MediaConnectState", ctypes.c_int),
        ("NetworkGuid", GUID),
        ("ConnectionType", ctypes.c_int),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]


class MIB_IF_TABLE2(ctypes.Structure):
    _fields_ = [
        ("NumEntries", wintypes.ULONG),
        ("Table", MIB_IF_ROW2 * 1),
    ]


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class MIB_UDPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class MIB_UDP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class MIB_IPNETROW(ctypes.Structure):
    _fields_ = [
        ("dwIndex", wintypes.DWORD),
        ("dwPhysAddrLen", wintypes.DWORD),
        ("bPhysAddr", ctypes.c_ubyte * 8),
        ("dwAddr", wintypes.DWORD),
        ("dwType", wintypes.DWORD),
    ]


class MIB_TCPSTATS(ctypes.Structure):
    _fields_ = [
        ("dwRtoAlgorithm", wintypes.DWORD),
        ("dwRtoMin", wintypes.DWORD),
        ("dwRtoMax", wintypes.DWORD),
        ("dwMaxConn", wintypes.DWORD),
        ("dwActiveOpens", wintypes.DWORD),
        ("dwPassiveOpens", wintypes.DWORD),
        ("dwAttemptFails", wintypes.DWORD),
        ("dwEstabResets", wintypes.DWORD),
        ("dwCurrEstab", wintypes.DWORD),
        ("dwInSegs", wintypes.DWORD),
        ("dwOutSegs", wintypes.DWORD),
        ("dwRetransSegs", wintypes.DWORD),
        ("dwInErrs", wintypes.DWORD),
        ("dwOutRsts", wintypes.DWORD),
        ("dwNumConns", wintypes.DWORD),
    ]


class MIB_UDPSTATS(ctypes.Structure):
    _fields_ = [
        ("dwInDatagrams", wintypes.DWORD),
        ("dwNoPorts", wintypes.DWORD),
        ("dwInErrs", wintypes.DWORD),
        ("dwOutDatagrams", wintypes.DWORD),
        ("dwNumAddrs", wintypes.DWORD),
    ]


# Function signatures
iphlpapi.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.POINTER(MIB_IF_TABLE2))]
iphlpapi.GetIfTable2.restype = wintypes.DWORD
iphlpapi.FreeMibTable.argtypes = [ctypes.c_void_p]
iphlpapi.FreeMibTable.restype = None

iphlpapi.GetExtendedTcpTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.ULONG),
    wintypes.BOOL,
    wintypes.ULONG,
    ctypes.c_int,
    wintypes.ULONG,
]
iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

iphlpapi.GetExtendedUdpTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.ULONG),
    wintypes.BOOL,
    wintypes.ULONG,
    ctypes.c_int,
    wintypes.ULONG,
]
iphlpapi.GetExtendedUdpTable.restype = wintypes.DWORD

iphlpapi.GetIpNetTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.ULONG),
    wintypes.BOOL,
]
iphlpapi.GetIpNetTable.restype = wintypes.DWORD

iphlpapi.GetTcpStatisticsEx.argtypes = [ctypes.POINTER(MIB_TCPSTATS), wintypes.ULONG]
iphlpapi.GetTcpStatisticsEx.restype = wintypes.DWORD

iphlpapi.GetUdpStatisticsEx.argtypes = [ctypes.POINTER(MIB_UDPSTATS), wintypes.ULONG]
iphlpapi.GetUdpStatisticsEx.restype = wintypes.DWORD

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL


def _ipv4_from_dword(dword_val: int) -> str:
    return socket.inet_ntoa(struct.pack("<I", dword_val))


def _port_from_dword(dword_val: int) -> int:
    return socket.ntohs(dword_val & 0xFFFF)


def _ipv6_from_bytes(raw: ctypes.Array[ctypes.c_ubyte]) -> str:
    return socket.inet_ntop(socket.AF_INET6, bytes(raw))


def _format_mac(addr_bytes: ctypes.Array[ctypes.c_ubyte], length: int) -> str:
    if length <= 0 or length > 32:
        return ""
    return "-".join(f"{addr_bytes[i]:02X}" for i in range(length))


class ProcessResolver:
    """Caches PID -> executable name mappings with TTL."""

    def __init__(self, ttl: float = 15.0) -> None:
        self._ttl = ttl
        self._cache: dict[int, tuple[str, float]] = {0: ("System Idle", float("inf")), 4: ("System", float("inf"))}
        self._lock = threading.Lock()

    def resolve(self, pid: int) -> str:
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(pid)
            if cached and (now - cached[1] < self._ttl):
                return cached[0]

        name = self._query_pid(pid)
        with self._lock:
            self._cache[pid] = (name, now)
        return name

    @staticmethod
    def _query_pid(pid: int) -> str:
        if pid == 0:
            return "System Idle"
        if pid == 4:
            return "System"
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return f"PID:{pid}"
        try:
            buf_len = wintypes.DWORD(512)
            buf = ctypes.create_unicode_buffer(512)
            if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
                return os.path.basename(buf.value)
            return f"PID:{pid}"
        finally:
            kernel32.CloseHandle(handle)


class ReverseDnsCache:
    """Non-blocking background reverse DNS cache."""

    def __init__(self, max_entries: int = 1024) -> None:
        self._cache: dict[str, str] = {}
        self._pending: set[str] = set()
        self._lock = threading.Lock()
        self._max_entries = max_entries

    def lookup(self, ip: str) -> str:
        if not ip or ip in ("0.0.0.0", "::", "127.0.0.1", "::1"):
            return ""
        with self._lock:
            if ip in self._cache:
                return self._cache[ip]
            if ip in self._pending or len(self._cache) >= self._max_entries:
                return ""
            self._pending.add(ip)

        t = threading.Thread(target=self._resolve_worker, args=(ip,), daemon=True)
        t.start()
        return ""

    def _resolve_worker(self, ip: str) -> None:
        host = ""
        try:
            host, _, _ = socket.gethostbyaddr(ip)
        except Exception:
            host = ""
        with self._lock:
            self._cache[ip] = host
            self._pending.discard(ip)


def get_interfaces() -> list[dict[str, Any]]:
    """Return all network interfaces and their byte/packet counters via GetIfTable2."""
    table_ptr = ctypes.POINTER(MIB_IF_TABLE2)()
    rc = iphlpapi.GetIfTable2(ctypes.byref(table_ptr))
    if rc != 0:
        raise OSError(f"GetIfTable2 failed with code {rc}")
    try:
        num = table_ptr.contents.NumEntries
        # Compute pointer to Table[0] safely using offsetof
        base_addr = ctypes.addressof(table_ptr.contents) + MIB_IF_TABLE2.Table.offset
        row_size = ctypes.sizeof(MIB_IF_ROW2)
        results: list[dict[str, Any]] = []
        for i in range(num):
            row = MIB_IF_ROW2.from_address(base_addr + i * row_size)
            # Filter hardware & active virtual interfaces with non-zero counters or Up status
            mac = _format_mac(row.PhysicalAddress, row.PhysicalAddressLength)
            is_hw = bool(row.InterfaceAndOperStatusFlags & 0x01)
            is_filter = bool(row.InterfaceAndOperStatusFlags & 0x02)
            if is_filter:
                continue
            oper = OPER_STATUS.get(row.OperStatus, str(row.OperStatus))
            if not is_hw and oper != "Up" and row.InOctets == 0 and row.OutOctets == 0:
                continue
            results.append(
                {
                    "index": int(row.InterfaceIndex),
                    "alias": row.Alias,
                    "description": row.Description,
                    "mac": mac,
                    "mtu": int(row.Mtu),
                    "type": int(row.Type),
                    "is_hardware": is_hw,
                    "oper_status": oper,
                    "connected": row.MediaConnectState == 1,
                    "rx_link_bps": int(row.ReceiveLinkSpeed),
                    "tx_link_bps": int(row.TransmitLinkSpeed),
                    "rx_bytes": int(row.InOctets),
                    "tx_bytes": int(row.OutOctets),
                    "rx_packets": int(row.InUcastPkts + row.InNUcastPkts),
                    "tx_packets": int(row.OutUcastPkts + row.OutNUcastPkts),
                    "rx_errors": int(row.InErrors),
                    "tx_errors": int(row.OutErrors),
                    "rx_discards": int(row.InDiscards),
                    "tx_discards": int(row.OutDiscards),
                }
            )
        return results
    finally:
        iphlpapi.FreeMibTable(table_ptr)


def _get_extended_tcp_for_family(family: int, proc_resolver: ProcessResolver) -> list[dict[str, Any]]:
    size = wintypes.ULONG(0)
    iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
    if size.value == 0:
        return []
    buf = (ctypes.c_ubyte * size.value)()
    rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
    if rc != 0:
        return []

    num_entries = struct.unpack_from("<I", buf, 0)[0]
    row_cls = MIB_TCPROW_OWNER_PID if family == AF_INET else MIB_TCP6ROW_OWNER_PID
    row_size = ctypes.sizeof(row_cls)
    base = ctypes.addressof(buf) + 4
    rows: list[dict[str, Any]] = []
    for i in range(num_entries):
        row = row_cls.from_address(base + i * row_size)
        pid = int(row.dwOwningPid)
        if family == AF_INET:
            local_ip = _ipv4_from_dword(row.dwLocalAddr)
            remote_ip = _ipv4_from_dword(row.dwRemoteAddr)
        else:
            local_ip = _ipv6_from_bytes(row.ucLocalAddr)
            remote_ip = _ipv6_from_bytes(row.ucRemoteAddr)
        local_port = _port_from_dword(row.dwLocalPort)
        remote_port = _port_from_dword(row.dwRemotePort) if row.dwState != 2 else 0
        rows.append(
            {
                "proto": "TCP6" if family == AF_INET6 else "TCP",
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "state": TCP_STATES.get(row.dwState, str(row.dwState)),
                "pid": pid,
                "process": proc_resolver.resolve(pid),
            }
        )
    return rows


def _get_extended_udp_for_family(family: int, proc_resolver: ProcessResolver) -> list[dict[str, Any]]:
    size = wintypes.ULONG(0)
    iphlpapi.GetExtendedUdpTable(None, ctypes.byref(size), False, family, UDP_TABLE_OWNER_PID, 0)
    if size.value == 0:
        return []
    buf = (ctypes.c_ubyte * size.value)()
    rc = iphlpapi.GetExtendedUdpTable(buf, ctypes.byref(size), False, family, UDP_TABLE_OWNER_PID, 0)
    if rc != 0:
        return []

    num_entries = struct.unpack_from("<I", buf, 0)[0]
    row_cls = MIB_UDPROW_OWNER_PID if family == AF_INET else MIB_UDP6ROW_OWNER_PID
    row_size = ctypes.sizeof(row_cls)
    base = ctypes.addressof(buf) + 4
    rows: list[dict[str, Any]] = []
    for i in range(num_entries):
        row = row_cls.from_address(base + i * row_size)
        pid = int(row.dwOwningPid)
        local_ip = _ipv4_from_dword(row.dwLocalAddr) if family == AF_INET else _ipv6_from_bytes(row.ucLocalAddr)
        rows.append(
            {
                "proto": "UDP6" if family == AF_INET6 else "UDP",
                "local_ip": local_ip,
                "local_port": _port_from_dword(row.dwLocalPort),
                "remote_ip": "*",
                "remote_port": 0,
                "state": "BOUND",
                "pid": pid,
                "process": proc_resolver.resolve(pid),
            }
        )
    return rows


def get_connections(proc_resolver: ProcessResolver) -> list[dict[str, Any]]:
    return (
        _get_extended_tcp_for_family(AF_INET, proc_resolver)
        + _get_extended_tcp_for_family(AF_INET6, proc_resolver)
        + _get_extended_udp_for_family(AF_INET, proc_resolver)
        + _get_extended_udp_for_family(AF_INET6, proc_resolver)
    )


def get_arp_table(iface_names: dict[int, str] | None = None) -> list[dict[str, Any]]:
    """Return IPv4 ARP entries via GetIpNetTable."""
    size = wintypes.ULONG(0)
    iphlpapi.GetIpNetTable(None, ctypes.byref(size), True)
    if size.value == 0:
        return []
    buf = (ctypes.c_ubyte * size.value)()
    rc = iphlpapi.GetIpNetTable(buf, ctypes.byref(size), True)
    if rc != 0:
        return []

    num_entries = struct.unpack_from("<I", buf, 0)[0]
    row_size = ctypes.sizeof(MIB_IPNETROW)
    base = ctypes.addressof(buf) + 4
    arp_types = {1: "Other", 2: "Invalid", 3: "Dynamic", 4: "Static"}
    results: list[dict[str, Any]] = []
    for i in range(num_entries):
        row = MIB_IPNETROW.from_address(base + i * row_size)
        ip = _ipv4_from_dword(row.dwAddr)
        mac = _format_mac(row.bPhysAddr, row.dwPhysAddrLen)
        kind = arp_types.get(row.dwType, str(row.dwType))
        # Skip multicast/broadcast & invalid/empty entries
        first_octet = int(ip.split(".")[0])
        if first_octet >= 224 or ip.endswith(".255") or not mac or mac == "00-00-00-00-00-00" or kind == "Invalid":
            continue
        results.append(
            {
                "ip": ip,
                "mac": mac,
                "type": kind,
                "if_index": int(row.dwIndex),
                "interface": (iface_names or {}).get(int(row.dwIndex), f"If {row.dwIndex}"),
            }
        )
    return results


def get_protocol_stats() -> dict[str, Any]:
    tcp = MIB_TCPSTATS()
    udp = MIB_UDPSTATS()
    iphlpapi.GetTcpStatisticsEx(ctypes.byref(tcp), AF_INET)
    iphlpapi.GetUdpStatisticsEx(ctypes.byref(udp), AF_INET)
    return {
        "tcp_active_opens": int(tcp.dwActiveOpens),
        "tcp_passive_opens": int(tcp.dwPassiveOpens),
        "tcp_attempt_fails": int(tcp.dwAttemptFails),
        "tcp_estab_resets": int(tcp.dwEstabResets),
        "tcp_curr_estab": int(tcp.dwCurrEstab),
        "tcp_in_segs": int(tcp.dwInSegs),
        "tcp_out_segs": int(tcp.dwOutSegs),
        "tcp_retrans_segs": int(tcp.dwRetransSegs),
        "tcp_in_errs": int(tcp.dwInErrs),
        "tcp_out_rsts": int(tcp.dwOutRsts),
        "udp_in_datagrams": int(udp.dwInDatagrams),
        "udp_out_datagrams": int(udp.dwOutDatagrams),
        "udp_no_ports": int(udp.dwNoPorts),
        "udp_in_errs": int(udp.dwInErrs),
    }


def get_capture_capabilities() -> dict[str, Any]:
    tshark_path = r"C:\Program Files\Wireshark\tshark.exe"
    npcap_dll = r"C:\Windows\System32\Npcap\wpcap.dll"
    return {
        "tshark_installed": os.path.exists(tshark_path),
        "npcap_installed": os.path.exists(npcap_dll),
        "mode": "deep_packet" if (os.path.exists(tshark_path) and os.path.exists(npcap_dll)) else "os_telemetry",
    }
