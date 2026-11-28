"""Real-time network traffic monitoring server (SSE + REST + static dashboard)."""

from __future__ import annotations

import argparse
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import socket
import subprocess
import threading
import time
from typing import Any
from urllib.parse import urlparse

import win_net_telemetry as telemetry

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DASHBOARD_PATH = os.path.join(BASE_DIR, "dashboard.html")

WELL_KNOWN_PORTS = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    135: "MS-RPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP-Sub",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1900: "SSDP",
    3306: "MySQL",
    3389: "RDP",
    5353: "mDNS",
    5355: "LLMNR",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

CLEARTEXT_PORTS = {
    21: ("FTP", "Alta", "ftp"),
    23: ("Telnet", "Crítica", "telnet"),
    80: ("HTTP (sem TLS)", "Média", "http"),
    110: ("POP3", "Alta", "pop"),
    143: ("IMAP", "Alta", "imap"),
    139: ("NetBIOS", "Média", "nbss"),
    445: ("SMB", "Média", "smb || smb2"),
    3389: ("RDP", "Média", "rdp"),
    5900: ("VNC", "Alta", "vnc"),
}

LOOPBACK_IPS = {"127.0.0.1", "::1", "0.0.0.0", "::", "*"}


def _is_loopback(ip: str) -> bool:
    return ip in LOOPBACK_IPS or ip.startswith("127.")


def _get_default_gateway_and_subnet() -> tuple[str, str, str]:
    """Return (local_ip, gateway_ip, cidr_prefix) for the primary IPv4 route if available."""
    local_ip = ""
    gateway_ip = ""
    cidr = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except Exception:
        local_ip = ""
    if local_ip:
        parts = local_ip.split(".")
        if len(parts) == 4:
            cidr = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
            gateway_ip = f"{parts[0]}.{parts[1]}.{parts[2]}.1"
    return local_ip, gateway_ip, cidr


class NetworkMonitor:
    """Background collector maintaining 1-second deltas, rolling history, and SOC alerts."""

    def __init__(self, interval: float = 1.0, history_len: int = 120) -> None:
        self.interval = interval
        self.history_len = history_len
        self._proc_resolver = telemetry.ProcessResolver()
        self._dns_cache = telemetry.ReverseDnsCache()
        self._capabilities = telemetry.get_capture_capabilities()

        self._lock = threading.Lock()
        self._prev_ifaces: dict[int, dict[str, Any]] = {}
        self._prev_proto: dict[str, Any] = {}
        self._prev_time: float | None = None
        self._history: deque[dict[str, Any]] = deque(maxlen=history_len)
        self._latest_snapshot: dict[str, Any] = {}

        self._gateway_baseline_mac: dict[str, str] = {}
        self._seen_arp_ips: set[str] = set()
        self._lan_scan_running = False
        self._last_lan_scan: str | None = None

        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)

    def start(self) -> None:
        self.sample_once()
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self.interval):
            try:
                self.sample_once()
            except Exception as exc:
                with self._lock:
                    if self._latest_snapshot:
                        self._latest_snapshot["error"] = str(exc)

    def sample_once(self) -> dict[str, Any]:
        now_mono = time.monotonic()
        now_iso = datetime.now().strftime("%H:%M:%S")
        local_ip, guessed_gw, subnet_cidr = _get_default_gateway_and_subnet()

        interfaces = telemetry.get_interfaces()
        iface_map = {iface["index"]: iface["alias"] for iface in interfaces}
        conns = telemetry.get_connections(self._proc_resolver)
        arp_entries = telemetry.get_arp_table(iface_map)
        proto_stats = telemetry.get_protocol_stats()

        dt = (now_mono - self._prev_time) if self._prev_time is not None else self.interval
        if dt <= 0.05:
            dt = self.interval

        enriched_ifaces: list[dict[str, Any]] = []
        total_rx_bps = 0.0
        total_tx_bps = 0.0
        total_rx_pps = 0.0
        total_tx_pps = 0.0

        for iface in interfaces:
            idx = iface["index"]
            prev = self._prev_ifaces.get(idx)
            rx_bps = 0.0
            tx_bps = 0.0
            rx_pps = 0.0
            tx_pps = 0.0
            if prev is not None:
                d_rx = max(0, iface["rx_bytes"] - prev["rx_bytes"])
                d_tx = max(0, iface["tx_bytes"] - prev["tx_bytes"])
                d_rx_p = max(0, iface["rx_packets"] - prev["rx_packets"])
                d_tx_p = max(0, iface["tx_packets"] - prev["tx_packets"])
                rx_bps = (d_rx * 8.0) / dt
                tx_bps = (d_tx * 8.0) / dt
                rx_pps = d_rx_p / dt
                tx_pps = d_tx_p / dt

            item = dict(iface)
            item["rx_bps"] = round(rx_bps, 1)
            item["tx_bps"] = round(tx_bps, 1)
            item["rx_pps"] = round(rx_pps, 1)
            item["tx_pps"] = round(tx_pps, 1)
            enriched_ifaces.append(item)

            # Aggregate active non-loopback interfaces
            is_loopback = "loopback" in iface["alias"].lower() or iface["type"] == 24
            if iface["oper_status"] == "Up" and not is_loopback:
                total_rx_bps += rx_bps
                total_tx_bps += tx_bps
                total_rx_pps += rx_pps
                total_tx_pps += tx_pps

        # Protocol counter deltas
        proto_deltas: dict[str, float] = {}
        if self._prev_proto:
            for k in ("tcp_in_segs", "tcp_out_segs", "tcp_retrans_segs", "tcp_attempt_fails", "udp_in_datagrams", "udp_out_datagrams"):
                proto_deltas[k] = round(max(0, proto_stats.get(k, 0) - self._prev_proto.get(k, 0)) / dt, 1)
        else:
            proto_deltas = {k: 0.0 for k in ("tcp_in_segs", "tcp_out_segs", "tcp_retrans_segs", "tcp_attempt_fails", "udp_in_datagrams", "udp_out_datagrams")}

        # Enrich connections + compute summaries
        state_counts: Counter[str] = Counter()
        proc_stats: dict[str, dict[str, Any]] = {}
        remote_stats: dict[str, dict[str, Any]] = {}
        enriched_conns: list[dict[str, Any]] = []

        for c in conns:
            state = c["state"]
            proto = c["proto"]
            state_counts[state] += 1
            r_ip = c["remote_ip"]
            r_port = c["remote_port"]
            l_port = c["local_port"]
            port_key = r_port if r_port > 0 else l_port
            svc = WELL_KNOWN_PORTS.get(port_key, "")
            hostname = self._dns_cache.lookup(r_ip) if r_ip not in ("*", "0.0.0.0", "::") else ""

            row = dict(c)
            row["service"] = svc
            row["remote_host"] = hostname
            enriched_conns.append(row)

            proc_key = f"{c['process']}|{c['pid']}"
            p_entry = proc_stats.setdefault(
                proc_key,
                {
                    "process": c["process"],
                    "pid": c["pid"],
                    "total": 0,
                    "established": 0,
                    "listen": 0,
                    "syn_sent": 0,
                    "time_wait": 0,
                    "udp": 0,
                    "remote_ips": set(),
                },
            )
            p_entry["total"] += 1
            if proto.startswith("UDP"):
                p_entry["udp"] += 1
            elif state == "ESTABLISHED":
                p_entry["established"] += 1
            elif state == "LISTEN":
                p_entry["listen"] += 1
            elif state == "SYN_SENT":
                p_entry["syn_sent"] += 1
            elif state == "TIME_WAIT":
                p_entry["time_wait"] += 1
            if not _is_loopback(r_ip):
                p_entry["remote_ips"].add(r_ip)

            if not _is_loopback(r_ip) and state in ("ESTABLISHED", "SYN_SENT", "SYN_RCVD", "CLOSE_WAIT", "TIME_WAIT"):
                r_entry = remote_stats.setdefault(
                    r_ip,
                    {
                        "ip": r_ip,
                        "hostname": hostname,
                        "count": 0,
                        "processes": set(),
                        "ports": set(),
                    },
                )
                r_entry["count"] += 1
                r_entry["processes"].add(c["process"])
                if r_port > 0:
                    r_entry["ports"].add(r_port)

        top_processes = sorted(
            [
                {
                    "process": v["process"],
                    "pid": v["pid"],
                    "total": v["total"],
                    "established": v["established"],
                    "listen": v["listen"],
                    "syn_sent": v["syn_sent"],
                    "time_wait": v["time_wait"],
                    "udp": v["udp"],
                    "unique_remotes": len(v["remote_ips"]),
                }
                for v in proc_stats.values()
            ],
            key=lambda x: (x["established"], x["total"]),
            reverse=True,
        )[:20]

        top_remotes = sorted(
            [
                {
                    "ip": v["ip"],
                    "hostname": v["hostname"],
                    "count": v["count"],
                    "processes": sorted(v["processes"])[:5],
                    "ports": sorted(v["ports"])[:8],
                }
                for v in remote_stats.values()
            ],
            key=lambda x: x["count"],
            reverse=True,
        )[:20]

        # Enrich ARP entries
        enriched_arp: list[dict[str, Any]] = []
        for entry in arp_entries:
            role = "Gateway" if entry["ip"] == guessed_gw else "Host LAN"
            item = dict(entry)
            item["role"] = role
            enriched_arp.append(item)

        alerts = self._build_security_alerts(
            enriched_conns=enriched_conns,
            arp_entries=enriched_arp,
            guessed_gw=guessed_gw,
            state_counts=state_counts,
            proto_deltas=proto_deltas,
        )

        history_point = {
            "t": now_iso,
            "rx_bps": round(total_rx_bps, 1),
            "tx_bps": round(total_tx_bps, 1),
            "rx_pps": round(total_rx_pps, 1),
            "tx_pps": round(total_tx_pps, 1),
            "established": state_counts.get("ESTABLISHED", 0),
            "syn_sent": state_counts.get("SYN_SENT", 0),
            "time_wait": state_counts.get("TIME_WAIT", 0),
        }

        with self._lock:
            self._prev_ifaces = {i["index"]: i for i in interfaces}
            self._prev_proto = proto_stats
            self._prev_time = now_mono
            self._history.append(history_point)

            snapshot = {
                "timestamp": now_iso,
                "local_ip": local_ip,
                "gateway_ip": guessed_gw,
                "subnet_cidr": subnet_cidr,
                "capabilities": self._capabilities,
                "lan_scan": {
                    "running": self._lan_scan_running,
                    "last_run": self._last_lan_scan,
                },
                "summary": {
                    "rx_bps": round(total_rx_bps, 1),
                    "tx_bps": round(total_tx_bps, 1),
                    "rx_pps": round(total_rx_pps, 1),
                    "tx_pps": round(total_tx_pps, 1),
                    "tcp_established": state_counts.get("ESTABLISHED", 0),
                    "tcp_listen": state_counts.get("LISTEN", 0),
                    "tcp_syn_sent": state_counts.get("SYN_SENT", 0),
                    "tcp_time_wait": state_counts.get("TIME_WAIT", 0),
                    "tcp_total": sum(1 for c in enriched_conns if c["proto"].startswith("TCP")),
                    "udp_total": sum(1 for c in enriched_conns if c["proto"].startswith("UDP")),
                    "lan_hosts_count": len(enriched_arp) + (1 if local_ip else 0),
                },
                "protocol_stats": proto_stats,
                "protocol_rates": proto_deltas,
                "interfaces": sorted(
                    enriched_ifaces,
                    key=lambda x: (x["oper_status"] != "Up", not x["connected"], -x["rx_bytes"]),
                ),
                "history": list(self._history),
                "top_processes": top_processes,
                "top_remotes": top_remotes,
                "arp_hosts": sorted(enriched_arp, key=lambda x: tuple(int(p) for p in x["ip"].split("."))),
                "connections": enriched_conns,
                "alerts": alerts,
            }
            self._latest_snapshot = snapshot
            return snapshot

    def _build_security_alerts(
        self,
        enriched_conns: list[dict[str, Any]],
        arp_entries: list[dict[str, Any]],
        guessed_gw: str,
        state_counts: Counter[str],
        proto_deltas: dict[str, float],
    ) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []

        # 1. Gateway MAC consistency check (ARP Spoofing watch)
        mac_to_ips: dict[str, list[str]] = {}
        for a in arp_entries:
            mac_to_ips.setdefault(a["mac"], []).append(a["ip"])
            if a["ip"] == guessed_gw:
                prev_mac = self._gateway_baseline_mac.get(guessed_gw)
                if prev_mac is None:
                    self._gateway_baseline_mac[guessed_gw] = a["mac"]
                elif prev_mac != a["mac"]:
                    alerts.append(
                        {
                            "severity": "Crítica",
                            "title": "Alteração de MAC do Gateway Detectada (Possível ARP Spoofing)",
                            "detail": f"O gateway {guessed_gw} mudou de MAC {prev_mac} para {a['mac']}.",
                            "wireshark_filter": f"arp.src.proto_ipv4 == {guessed_gw}",
                            "tshark_cmd": f'tshark -i "Wi-Fi" -Y "arp.src.proto_ipv4 == {guessed_gw}"',
                        }
                    )

        for mac, ips in mac_to_ips.items():
            if len(ips) > 1:
                alerts.append(
                    {
                        "severity": "Alta",
                        "title": "Mesmo MAC Associado a Múltiplos IPs no ARP",
                        "detail": f"MAC {mac} responde pelos IPs: {', '.join(ips)}. Pode ser gateway/virtualização ou ARP spoofing.",
                        "wireshark_filter": f"eth.addr == {mac.lower().replace('-', ':')}",
                        "tshark_cmd": f'tshark -i "Wi-Fi" -Y "eth.addr == {mac.lower().replace("-", ":")}"',
                    }
                )

        # 2. Clear-text or sensitive external ports
        cleartext_hits: dict[int, list[dict[str, Any]]] = {}
        for c in enriched_conns:
            if c["state"] not in ("ESTABLISHED", "SYN_SENT"):
                continue
            if _is_loopback(c["remote_ip"]):
                continue
            rp = c["remote_port"]
            if rp in CLEARTEXT_PORTS:
                cleartext_hits.setdefault(rp, []).append(c)

        for port, hits in sorted(cleartext_hits.items()):
            svc_name, sev, ws_proto = CLEARTEXT_PORTS[port]
            sample = hits[0]
            remotes = sorted({f"{h['remote_ip']}:{port}" for h in hits})[:4]
            procs = sorted({h["process"] for h in hits})[:3]
            alerts.append(
                {
                    "severity": sev,
                    "title": f"Tráfego em Protocolo Não-Criptografado / Sensível ({svc_name} - Porta {port})",
                    "detail": f"{len(hits)} conexão(ões) ativa(s) via {', '.join(procs)} para {', '.join(remotes)}. Credenciais ou payload podem trafegar em texto claro.",
                    "wireshark_filter": f"tcp.port == {port} && {ws_proto}",
                    "tshark_cmd": f'tshark -i "Wi-Fi" -Y "tcp.port == {port}" -T fields -e ip.src -e ip.dst -e tcp.dstport',
                }
            )

        # 3. SYN_SENT / Connection failure / Retransmission anomalies
        syn_sent = state_counts.get("SYN_SENT", 0)
        if syn_sent >= 5:
            syn_procs = sorted({c["process"] for c in enriched_conns if c["state"] == "SYN_SENT"})[:4]
            alerts.append(
                {
                    "severity": "Média",
                    "title": f"Pico de Conexões em SYN_SENT ({syn_sent} pendentes)",
                    "detail": f"Processos tentando abrir conexões sem resposta: {', '.join(syn_procs)}. Pode indicar serviço inacessível, firewall bloqueando ou varredura/beaconing.",
                    "wireshark_filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0",
                    "tshark_cmd": 'tshark -i "Wi-Fi" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0"',
                }
            )

        retrans_rate = proto_deltas.get("tcp_retrans_segs", 0.0)
        if retrans_rate >= 15.0:
            alerts.append(
                {
                    "severity": "Média",
                    "title": f"Taxa Elevada de Retransmissões TCP ({retrans_rate:.0f} seg/s)",
                    "detail": "Indica perda de pacotes, congestionamento no enlace Wi-Fi/WAN ou latência alta.",
                    "wireshark_filter": "tcp.analysis.retransmission",
                    "tshark_cmd": 'tshark -i "Wi-Fi" -Y "tcp.analysis.retransmission"',
                }
            )

        time_wait = state_counts.get("TIME_WAIT", 0)
        if time_wait >= 50:
            alerts.append(
                {
                    "severity": "Informativa",
                    "title": f"Alto Volume de Conexões em TIME_WAIT ({time_wait})",
                    "detail": "Muitas conexões TCP curtas encerradas recentemente (comum em navegadores, APIs ou varreduras).",
                    "wireshark_filter": "tcp.flags.fin == 1 || tcp.flags.reset == 1",
                    "tshark_cmd": 'tshark -i "Wi-Fi" -Y "tcp.flags.fin == 1 || tcp.flags.reset == 1"',
                }
            )

        # 4. Npcap availability notice
        if not self._capabilities["npcap_installed"]:
            alerts.append(
                {
                    "severity": "Informativa",
                    "title": "Modo Telemetria OS (Npcap não instalado)",
                    "detail": "O painel está lendo estatísticas de interface, conexões TCP/UDP por processo e ARP nativamente via Windows IP Helper API (sem exigir privilégios de Admin). Para inspeção profunda L2/L7 ao vivo no Wireshark/tshark, instale o Npcap.",
                    "wireshark_filter": "ip || arp || dns",
                    "tshark_cmd": "tshark -D",
                }
            )

        return alerts

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._latest_snapshot

    def trigger_lan_scan(self) -> dict[str, Any]:
        with self._lock:
            if self._lan_scan_running:
                return {"started": False, "message": "Varredura já em andamento."}
            _, _, subnet_cidr = _get_default_gateway_and_subnet()
            if not subnet_cidr:
                return {"started": False, "message": "Sub-rede IPv4 local não identificada."}
            self._lan_scan_running = True

        t = threading.Thread(target=self._run_lan_scan, args=(subnet_cidr,), daemon=True)
        t.start()
        return {"started": True, "subnet": subnet_cidr}

    def _run_lan_scan(self, subnet_cidr: str) -> None:
        try:
            net = ipaddress.ip_network(subnet_cidr, strict=False)
            hosts = [str(ip) for ip in net.hosts()]

            def ping_one(ip_str: str) -> None:
                # Lightweight Windows ping (-n 1 -w 350) populates the OS ARP table
                subprocess.run(
                    ["ping", "-n", "1", "-w", "350", ip_str],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )

            with ThreadPoolExecutor(max_workers=64) as pool:
                list(pool.map(ping_one, hosts))
        finally:
            with self._lock:
                self._lan_scan_running = False
                self._last_lan_scan = datetime.now().strftime("%H:%M:%S")
            self.sample_once()


class DashboardHandler(BaseHTTPRequestHandler):
    monitor: NetworkMonitor

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/" or parsed.path == "/index.html":
            self._serve_dashboard()
        elif parsed.path == "/api/snapshot":
            self._send_json(self.monitor.get_snapshot())
        elif parsed.path == "/api/stream":
            self._serve_sse()
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/scan-lan":
            res = self.monitor.trigger_lan_scan()
            self._send_json(res)
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def _serve_dashboard(self) -> None:
        try:
            with open(DASHBOARD_PATH, "rb") as f:
                data = f.read()
        except OSError as exc:
            self.send_error(HTTPStatus.INTERNAL_SERVER_ERROR, f"Dashboard missing: {exc}")
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _serve_sse(self) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        last_sent_ts = ""
        try:
            while True:
                snap = self.monitor.get_snapshot()
                if snap:
                    payload = f"data: {json.dumps(snap, ensure_ascii=False)}\n\n".encode("utf-8")
                    self.wfile.write(payload)
                    self.wfile.flush()
                    last_sent_ts = snap.get("timestamp", "")
                time.sleep(self.monitor.interval)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return


def main() -> None:
    parser = argparse.ArgumentParser(description="Painel de Monitoramento de Rede em Tempo Real")
    parser.add_argument("--host", default="127.0.0.1", help="Endereço de bind (padrão: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Porta HTTP (padrão: 8765)")
    parser.add_argument("--interval", type=float, default=1.0, help="Intervalo de amostragem em segundos")
    args = parser.parse_args()

    monitor = NetworkMonitor(interval=args.interval)
    monitor.start()

    class BoundHandler(DashboardHandler):
        pass

    BoundHandler.monitor = monitor
    server = ThreadingHTTPServer((args.host, args.port), BoundHandler)
    print(f"Painel de Rede em Tempo Real rodando em http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        monitor.stop()
        server.server_close()


if __name__ == "__main__":
    main()
