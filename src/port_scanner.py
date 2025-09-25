"""
Port Scanner CLI supporting TCP and UDP scans with concurrency.

Usage examples:
    python -m src.port_scanner --host 127.0.0.1 --ports 1-1024 --protocol both --timeout 0.5 --workers 200 --verbose --out-json results.json --out-csv results.csv

Features:
- Validate host and port inputs (supports ranges like 20-25 and lists like 22,80,443)
- TCP scan uses non-blocking connect with per-port timeout
- UDP scan sends a probe and waits for response; classifies as open / closed / open|filtered
- Concurrency with ThreadPoolExecutor; worker count configurable
- Verbose mode for progress details
- Export results to JSON and CSV

Limitations:
- UDP classification is best-effort without raw sockets: no-response => open|filtered
- ICMP error detection varies by OS; on Windows a ConnectionResetError may indicate closed

Security:
- Only scan hosts you are authorized to test.
"""
from __future__ import annotations

import argparse
import csv
import json
import ipaddress
import socket
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Iterable, List, Dict, Tuple, Optional


DEFAULT_TIMEOUT = 1.0
DEFAULT_WORKERS = 200


@dataclass
class PortResult:
    protocol: str  # "tcp" or "udp"
    port: int
    state: str  # for TCP: open/closed; for UDP: open/closed/open|filtered
    reason: str  # short explanation e.g., "connect success", "timeout"


def debug(verbose: bool, msg: str) -> None:
    if verbose:
        print(msg, file=sys.stderr)


def validate_host(host: str) -> str:
    """Validate and return the host. Accepts IPv4/IPv6 or DNS name.

    If it's an IP address, return it. If DNS, try to resolve.
    """
    try:
        # If this parses, it's a valid IP literal
        ipaddress.ip_address(host)
        return host
    except ValueError:
        # Try DNS resolution
        try:
            resolved = socket.gethostbyname(host)
            return resolved
        except socket.gaierror as e:
            raise argparse.ArgumentTypeError(f"Host '{host}' inválido o no resolvible: {e}")


def parse_ports(ports_spec: str) -> List[int]:
    """Parse a port specification string into a sorted unique list of ports.

    Supported formats:
        - "20-25"
        - "22,80,443"
        - "20-25,53,123,8000-8100"
    """
    if not ports_spec or ports_spec.strip() == "":
        raise argparse.ArgumentTypeError("Especifique puertos con --ports, por ejemplo '20-1024' o '22,80,443'.")

    ports: set[int] = set()
    for part in ports_spec.split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            bounds = part.split('-')
            if len(bounds) != 2:
                raise argparse.ArgumentTypeError(f"Rango mal formado: '{part}'. Use formato inicio-fin, p. ej. 20-80.")
            start_s, end_s = bounds
            if not start_s.isdigit() or not end_s.isdigit():
                raise argparse.ArgumentTypeError(f"Rango mal formado: '{part}'. Valores deben ser numéricos.")
            start, end = int(start_s), int(end_s)
            if start <= 0 or end <= 0 or start > 65535 or end > 65535:
                raise argparse.ArgumentTypeError(f"Rango fuera de límites (1-65535): '{part}'.")
            if start > end:
                raise argparse.ArgumentTypeError(f"Rango mal formado: inicio({start}) > fin({end}) en '{part}'.")
            for p in range(start, end + 1):
                ports.add(p)
        else:
            if not part.isdigit():
                raise argparse.ArgumentTypeError(f"Puerto inválido: '{part}'.")
            p = int(part)
            if p <= 0 or p > 65535:
                raise argparse.ArgumentTypeError(f"Puerto fuera de límites (1-65535): {p}.")
            ports.add(p)

    if not ports:
        raise argparse.ArgumentTypeError("No se encontraron puertos válidos en la especificación.")

    return sorted(ports)


def tcp_scan_port(host: str, port: int, timeout: float) -> PortResult:
    """Attempt to connect via TCP to determine if port is open.

    Returns open if connect succeeds, closed otherwise (timeout or refused).
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            result = s.connect_ex((host, port))
            # connect_ex returns 0 on success; non-zero error code otherwise
            if result == 0:
                return PortResult("tcp", port, "open", "connect success")
            else:
                # Distinguish common errors
                if result in (socket.errno.ECONNREFUSED, getattr(socket.errno, 'WSAECONNREFUSED', 10061)):
                    return PortResult("tcp", port, "closed", "connection refused")
                else:
                    return PortResult("tcp", port, "closed", f"error {result}")
        except socket.timeout:
            return PortResult("tcp", port, "closed", "timeout")
        except Exception as e:
            return PortResult("tcp", port, "closed", f"exception: {type(e).__name__}")


def udp_scan_port(host: str, port: int, timeout: float) -> PortResult:
    """Best-effort UDP port status.

    Heuristic used:
    - Send an empty datagram and then attempt to receive.
    - If any response is received => "open" (service responded UDP)
    - If an ICMP Port Unreachable is delivered, some OSes raise ConnectionRefused/Reset => "closed"
    - If timeout occurs with no response => "open|filtered" (could be silently dropped by firewall or open service that didn't respond to our probe)
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            # connecting a UDP socket sets default peer and lets us use recv() w/o address
            s.connect((host, port))
            # Send minimal payload
            s.send(b"")
            # Wait for any response
            _ = s.recv(1024)
            return PortResult("udp", port, "open", "udp response received")
        except (ConnectionRefusedError, ConnectionResetError):
            # Often indicates ICMP port unreachable => closed
            return PortResult("udp", port, "closed", "icmp port unreachable")
        except socket.timeout:
            return PortResult("udp", port, "open|filtered", "no response (timeout)")
        except Exception as e:
            # For unknown errors, conservatively mark as open|filtered
            return PortResult("udp", port, "open|filtered", f"exception: {type(e).__name__}")


def scan_host(
    host: str,
    ports: Iterable[int],
    protocol: str,
    timeout: float,
    workers: int,
    verbose: bool,
) -> List[PortResult]:
    host_ip = validate_host(host)
    debug(verbose, f"Host objetivo: {host} (resuelto: {host_ip})")
    port_list = list(ports)
    results: List[PortResult] = []

    lock = threading.Lock()

    def submit_scan(executor: ThreadPoolExecutor, proto: str, p: int):
        if proto == "tcp":
            return executor.submit(tcp_scan_port, host_ip, p, timeout)
        else:
            return executor.submit(udp_scan_port, host_ip, p, timeout)

    protos: List[str]
    if protocol == "both":
        protos = ["tcp", "udp"]
    else:
        protos = [protocol]

    total_jobs = len(port_list) * len(protos)
    debug(verbose, f"Total de tareas: {total_jobs} (workers={workers}, timeout={timeout}s)")

    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_desc: Dict = {}
        for proto in protos:
            for p in port_list:
                fut = submit_scan(executor, proto, p)
                future_to_desc[fut] = (proto, p)

        completed = 0
        for fut in as_completed(future_to_desc):
            proto, p = future_to_desc[fut]
            try:
                res: PortResult = fut.result()
            except Exception as e:
                res = PortResult(proto, p, "error", f"exception: {type(e).__name__}")
            with lock:
                results.append(res)
                completed += 1
            if verbose and (completed % max(1, total_jobs // 10) == 0):
                debug(verbose, f"Progreso: {completed}/{total_jobs}…")

    # Order results by protocol then port
    results.sort(key=lambda r: (r.protocol, r.port))
    return results


def export_json(path: str, host: str, protocol: str, results: List[PortResult]) -> None:
    payload = {
        "scanned_at": datetime.utcnow().isoformat() + "Z",
        "host": host,
        "protocol": protocol,
        "results": [asdict(r) for r in results],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def export_csv(path: str, results: List[PortResult]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["protocol", "port", "state", "reason"])
        for r in results:
            writer.writerow([r.protocol, r.port, r.state, r.reason])


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Escáner de puertos TCP/UDP con concurrencia. Solo use con autorización.",
    )
    p.add_argument("--host", required=True, help="Host objetivo (IP o nombre DNS)")
    p.add_argument(
        "--ports",
        required=True,
        help="Puertos a escanear. Ejemplos: '20-1024', '22,80,443', '20-25,53,123'",
    )
    p.add_argument(
        "--protocol",
        choices=["tcp", "udp", "both"],
        default="both",
        help="Protocolo a escanear (predeterminado: both)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Timeout por puerto en segundos (predeterminado: {DEFAULT_TIMEOUT})",
    )
    p.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Número de hilos concurrentes (predeterminado: {DEFAULT_WORKERS})",
    )
    p.add_argument("--verbose", action="store_true", help="Modo detallado de salida")
    p.add_argument("--out-json", help="Ruta para exportar resultados en JSON")
    p.add_argument("--out-csv", help="Ruta para exportar resultados en CSV")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        ports = parse_ports(args.ports)
    except argparse.ArgumentTypeError as e:
        parser.error(str(e))
        return 2  # unreachable due to SystemExit

    try:
        results = scan_host(
            host=args.host,
            ports=ports,
            protocol=args.protocol,
            timeout=args.timeout,
            workers=args.workers,
            verbose=args.verbose,
        )
    except argparse.ArgumentTypeError as e:
        parser.error(str(e))
        return 2

    # Print summary to stdout
    open_tcp = [r for r in results if r.protocol == "tcp" and r.state == "open"]
    open_udp = [r for r in results if r.protocol == "udp" and r.state == "open"]
    maybe_udp = [r for r in results if r.protocol == "udp" and r.state == "open|filtered"]

    print(f"Resultados para {args.host} ({args.protocol})")
    if open_tcp:
        print("TCP abiertos:", ", ".join(str(r.port) for r in sorted(open_tcp, key=lambda x: x.port)))
    if open_udp:
        print("UDP abiertos:", ", ".join(str(r.port) for r in sorted(open_udp, key=lambda x: x.port)))
    if maybe_udp:
        print(
            "UDP open|filtered:",
            ", ".join(str(r.port) for r in sorted(maybe_udp, key=lambda x: x.port)),
        )

    if args.out_json:
        export_json(args.out_json, args.host, args.protocol, results)
        print(f"JSON exportado a {args.out_json}")
    if args.out_csv:
        export_csv(args.out_csv, results)
        print(f"CSV exportado a {args.out_csv}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
