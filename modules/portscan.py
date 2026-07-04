from __future__ import annotations

import concurrent.futures
import errno
import socket
from typing import Any

from core.confidence import portscan_confidence
from core.types import PORTSCAN_DEFAULT, ModuleResult, ScanContext, error_result, evidence, success, timeout_result

SCAN_TIMEOUT = 0.3
VERIFY_TIMEOUT = 0.2
MAX_THREADS = 50

COMMON_PORTS: list[int] = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53,
    79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
    139, 143, 179, 199, 389, 427, 443, 444, 445, 465,
    513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1030,
    1433, 1521, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121,
    2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
    5060, 5101, 5190, 5222, 5223, 5269, 5280, 5432, 5631, 5666,
    5800, 5900, 5901, 5902, 5903, 6000, 6001, 6646, 7070, 8000,
    8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768,
]

KNOWN_SERVICES: dict[int, str] = {
    7: "echo", 9: "discard", 13: "daytime", 21: "ftp", 22: "ssh",
    23: "telnet", 25: "smtp", 26: "rsftp", 37: "time", 53: "domain",
    79: "finger", 80: "http", 81: "hosts2-ns", 88: "kerberos",
    106: "3com-tsmux", 110: "pop3", 111: "sunrpc", 113: "ident",
    119: "nntp", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    179: "bgp", 199: "smux", 389: "ldap", 427: "svrloc", 443: "https",
    444: "snpp", 445: "microsoft-ds", 465: "smtps", 513: "login",
    514: "shell", 515: "printer", 543: "klogin", 544: "kshell",
    548: "afp", 554: "rtsp", 587: "submission", 631: "ipp", 646: "ldp",
    873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s",
    1025: "blackjack", 1026: "cap", 1027: "exosee", 1028: "unknown",
    1029: "ms-lsa", 1030: "iad1", 1433: "ms-sql-s", 1521: "oracle",
    1720: "h323q931", 1723: "pptp", 1755: "wms", 1900: "ssdp",
    2000: "cisco-sccp", 2001: "dc", 2049: "nfs", 2121: "ccproxy-ftp",
    2717: "pn-requester", 3000: "hbci", 3128: "squid-http", 3306: "mysql",
    3389: "ms-wbt-server", 3986: "mapper-ws", 4899: "radmin",
    5000: "commplex-main", 5009: "airport-admin", 5051: "ida-agent",
    5060: "sip", 5101: "admdog", 5190: "aol", 5222: "xmpp-client",
    5223: "xmpp-client", 5269: "xmpp-server", 5280: "xmpp-bosh",
    5432: "postgresql", 5631: "pcanywheredata", 5666: "nrpe",
    5800: "vnc-http", 5900: "vnc", 5901: "vnc-1", 5902: "vnc-2",
    5903: "vnc-3", 6000: "x11", 6001: "x11-1", 6646: "unknown",
    7070: "realserver", 8000: "http-alt", 8008: "http", 8009: "ajp13",
    8080: "http-proxy", 8081: "blackice-icecap", 8443: "https-alt",
    8888: "sun-answerbook", 9100: "jetdirect", 9999: "abyss",
    10000: "snet-sensor-mgmt", 32768: "filenet-tms",
}


class ProbeStats:
    __slots__ = ("timeouts", "refused", "errors", "completed")

    def __init__(self) -> None:
        self.timeouts = 0
        self.refused = 0
        self.errors = 0
        self.completed = 0


def _service_for(port: int) -> str:
    return KNOWN_SERVICES.get(port, "unknown")


def _resolve_target(domain: str, context: ScanContext) -> str:
    dns_result = context.get("results", {}).get("dns")
    if dns_result and dns_result.get("data", {}).get("A"):
        return dns_result["data"]["A"][0]
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return domain


def _tcp_connect(host: str, port: int, timeout: float) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((host, port))
        if result == 0:
            return "open"
        if result in (errno.ECONNREFUSED, 111):
            return "refused"
        return "error"
    except socket.timeout:
        return "timeout"
    except OSError:
        return "error"
    finally:
        sock.close()


def _probe_port(
    host: str,
    port: int,
    stats: ProbeStats,
) -> tuple[dict[str, Any] | None, list]:
    ev = []
    first = _tcp_connect(host, port, SCAN_TIMEOUT)
    stats.completed += 1

    if first == "timeout":
        stats.timeouts += 1
        ev.append(evidence("tcp_probe_complete", f"{host}:{port}", "timeout"))
        return None, ev
    if first == "refused":
        stats.refused += 1
        ev.append(evidence("tcp_probe_complete", f"{host}:{port}", "connection_refused"))
        return None, ev
    if first != "open":
        stats.errors += 1
        ev.append(evidence("tcp_probe_complete", f"{host}:{port}", "error"))
        return None, ev

    second = _tcp_connect(host, port, VERIFY_TIMEOUT)
    if second != "open":
        stats.errors += 1
        ev.append(evidence("tcp_probe_complete", f"{host}:{port}", "verify_failed"))
        return None, ev

    ev.append(evidence("tcp_connection", f"{host}:{port}", "connection_success"))
    return {"port": port, "service": _service_for(port)}, ev


def run(domain: str, context: ScanContext) -> ModuleResult:
    host = _resolve_target(domain, context)
    data: dict[str, Any] = {
        "open_ports": [],
        "scan": {
            "target_host": host,
            "probed_ports": list(COMMON_PORTS),
            "summary": {},
        },
    }
    stats = ProbeStats()
    open_ports: list[dict[str, Any]] = []
    all_evidence: list = []
    module_timed_out = False

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_THREADS) as pool:
            futures = {
                pool.submit(_probe_port, host, port, stats): port
                for port in COMMON_PORTS
            }
            for future in concurrent.futures.as_completed(futures):
                try:
                    result, ev = future.result(timeout=SCAN_TIMEOUT + 0.5)
                    all_evidence.extend(ev)
                    if result:
                        open_ports.append(result)
                except concurrent.futures.TimeoutError:
                    module_timed_out = True
                    stats.timeouts += 1
                except Exception:
                    stats.errors += 1

        open_ports.sort(key=lambda item: item["port"])
        data["open_ports"] = open_ports
        data["scan"]["summary"] = {
            "probed": len(COMMON_PORTS),
            "open": len(open_ports),
            "refused": stats.refused,
            "timeout": stats.timeouts,
            "errors": stats.errors,
        }

        confidence = portscan_confidence(all_evidence, len(COMMON_PORTS))

        if module_timed_out and not open_ports:
            return timeout_result(
                data,
                "Port scan timed out before completing",
                evidence_list=all_evidence,
                confidence=confidence,
            )

        return success(data, all_evidence, confidence=confidence)
    except Exception as exc:
        return error_result(data, str(exc), evidence_list=all_evidence, confidence=0.0)
