#!/usr/bin/env python3
"""
TCP Port Scanner
Scans open/closed/filtered ports on a target host using concurrent threads.
Usage:
    python port_scanner.py <host> [options]
Examples:
    python port_scanner.py 127.0.0.1
    python port_scanner.py scanme.nmap.org -p 1-1024
    python port_scanner.py 192.168.1.1 -p 22,80,443,8080
    python port_scanner.py example.com -p 1-500 -t 20 --log results.txt
"""

import socket
import argparse
import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# ── ANSI colour helpers ──────────────────────────────────────────────────────
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

BANNER = f"""{CYAN}{BOLD}
 ████████╗ ██████╗██████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗
    ██╔══╝██╔════╝██╔══██╗   ██╔════╝██╔════╝██╔══██╗████╗  ██║
    ██║   ██║     ██████╔╝   ███████╗██║     ███████║██╔██╗ ██║
    ██║   ██║     ██╔═══╝    ╚════██║██║     ██╔══██║██║╚██╗██║
    ██║   ╚██████╗██║        ███████║╚██████╗██║  ██║██║ ╚████║
    ╚═╝    ╚═════╝╚═╝        ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{RESET}{DIM}  concurrent TCP port scanner  ·  python socket + threadpool{RESET}
"""

# ── Well-known port descriptions ─────────────────────────────────────────────
KNOWN_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 9200: "Elasticsearch",
    27017: "MongoDB", 11211: "Memcached",
}


# ── Core scanner ─────────────────────────────────────────────────────────────
def scan_port(host: str, port: int, timeout: float) -> dict:
    """
    Attempt a TCP connect to host:port.
    Returns a result dict with keys: port, status, service, banner.
    Status values: 'open' | 'closed' | 'timeout' | 'error'
    """
    result = {
        "port":    port,
        "status":  "closed",
        "service": KNOWN_PORTS.get(port, ""),
        "banner":  "",
    }
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            code = sock.connect_ex((host, port))
            if code == 0:
                result["status"] = "open"
                # Quick banner grab (optional – ignore failures)
                try:
                    sock.settimeout(0.5)
                    banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                    result["banner"] = banner[:80]   # cap length
                except Exception:
                    pass
            else:
                result["status"] = "closed"
    except socket.timeout:
        result["status"] = "timeout"
    except socket.gaierror as exc:
        result["status"] = "error"
        result["banner"] = f"DNS error: {exc}"
    except OSError as exc:
        result["status"] = "error"
        result["banner"] = str(exc)
    return result


def resolve_host(host: str) -> str:
    """Resolve hostname → IP; raise SystemExit on failure."""
    try:
        ip = socket.gethostbyname(host)
        if ip != host:
            print(f"{DIM}  resolved {host} → {ip}{RESET}")
        return ip
    except socket.gaierror as exc:
        print(f"{RED}[!] Cannot resolve host '{host}': {exc}{RESET}")
        sys.exit(1)


def parse_ports(port_arg: str) -> list[int]:
    """
    Parse port specification into a sorted list of integers.
    Accepts:
      • single port:  "80"
      • range:        "1-1024"
      • CSV list:     "22,80,443"
      • mixed:        "22,80,100-200,443"
    """
    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo.strip()), int(hi.strip())
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    invalid = [p for p in ports if not (1 <= p <= 65535)]
    if invalid:
        print(f"{YELLOW}[!] Ignoring out-of-range ports: {invalid}{RESET}")
        ports -= set(invalid)
    return sorted(ports)


# ── Pretty printer ────────────────────────────────────────────────────────────
def fmt_result(r: dict) -> str:
    port    = r["port"]
    status  = r["status"]
    service = f"  ({r['service']})" if r["service"] else ""
    banner  = f"  ↳ {r['banner']}"  if r["banner"]  else ""

    if status == "open":
        colour = GREEN
        icon   = "●"
    elif status == "timeout":
        colour = YELLOW
        icon   = "◌"
    elif status == "error":
        colour = RED
        icon   = "✗"
    else:
        colour = DIM
        icon   = "·"

    return f"  {colour}{icon} {port:>5}{RESET}  {colour}{status:<8}{RESET}{DIM}{service}{banner}{RESET}"


# ── Logging setup ─────────────────────────────────────────────────────────────
def setup_logger(log_file: str | None) -> logging.Logger:
    logger = logging.getLogger("port_scanner")
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s  %(levelname)-8s  %(message)s",
                            datefmt="%Y-%m-%d %H:%M:%S")
    # Console handler – only INFO+
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(fmt)
    logger.addHandler(ch)
    # File handler
    if log_file:
        fh = logging.FileHandler(log_file, mode="a", encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    return logger


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="Concurrent TCP port scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("host", help="Target hostname or IP address")
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help="Ports to scan. Examples: 80  1-1024  22,80,443  1-100,8080 (default: 1-1024)",
    )
    parser.add_argument(
        "-t", "--threads", type=int, default=100,
        help="Number of concurrent threads (default: 100)",
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="Per-port connection timeout in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--show-closed", action="store_true",
        help="Also print closed ports (verbose)",
    )
    parser.add_argument(
        "--show-timeout", action="store_true",
        help="Also print timed-out ports",
    )
    parser.add_argument(
        "--log", metavar="FILE",
        help="Append results to a log file",
    )
    args = parser.parse_args()

    print(BANNER)

    logger = setup_logger(args.log)

    host   = args.host
    ip     = resolve_host(host)
    ports  = parse_ports(args.ports)
    total  = len(ports)

    print(f"{BOLD}  Target  {RESET}: {CYAN}{host}{RESET} ({ip})")
    print(f"{BOLD}  Ports   {RESET}: {ports[0]}–{ports[-1]}  ({total} ports)")
    print(f"{BOLD}  Threads {RESET}: {args.threads}")
    print(f"{BOLD}  Timeout {RESET}: {args.timeout}s")
    if args.log:
        print(f"{BOLD}  Log     {RESET}: {args.log}")
    print(f"\n{DIM}  {'─' * 54}{RESET}")

    logger.info("Scan started — host=%s ip=%s ports=%s threads=%d timeout=%.1fs",
                host, ip, args.ports, args.threads, args.timeout)

    start_ts  = time.perf_counter()
    counts    = {"open": 0, "closed": 0, "timeout": 0, "error": 0}
    open_ports: list[dict] = []

    # ── Run concurrent scans ──────────────────────────────────────────────────
    done = 0
    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = {pool.submit(scan_port, ip, p, args.timeout): p for p in ports}
        for future in as_completed(futures):
            done += 1
            try:
                result = future.result()
            except Exception as exc:
                port = futures[future]
                result = {"port": port, "status": "error",
                          "service": "", "banner": str(exc)}

            status = result["status"]
            counts[status] = counts.get(status, 0) + 1

            # Print progress bar (overwrite same line)
            pct  = done / total * 100
            bar  = "█" * int(pct / 2) + "░" * (50 - int(pct / 2))
            sys.stdout.write(f"\r  {DIM}[{bar}] {pct:5.1f}%  {done}/{total}{RESET}")
            sys.stdout.flush()

            # Collect / log
            if status == "open":
                open_ports.append(result)
                log_msg = (f"OPEN   port={result['port']}  "
                           f"service={result['service'] or '?'}  "
                           f"banner={result['banner']!r}")
                logger.debug(log_msg)

            elif status == "timeout":
                logger.debug("TIMEOUT  port=%d", result["port"])

            elif status == "error":
                logger.warning("ERROR    port=%d  msg=%s", result["port"], result["banner"])

    elapsed = time.perf_counter() - start_ts
    sys.stdout.write("\r" + " " * 70 + "\r")   # clear progress bar

    # ── Results ───────────────────────────────────────────────────────────────
    print(f"\n{BOLD}  OPEN PORTS{RESET}  {DIM}({len(open_ports)} found){RESET}\n")
    if open_ports:
        open_ports.sort(key=lambda r: r["port"])
        for r in open_ports:
            print(fmt_result(r))
    else:
        print(f"  {DIM}No open ports found in the scanned range.{RESET}")

    if args.show_timeout or args.show_closed:
        print()

    print(f"\n{DIM}  {'─' * 54}")
    print(f"  open={GREEN}{counts['open']}{RESET}{DIM}  "
          f"closed={counts['closed']}  "
          f"timeout={YELLOW}{counts['timeout']}{RESET}{DIM}  "
          f"error={RED}{counts['error']}{RESET}{DIM}  "
          f"time={elapsed:.2f}s{RESET}\n")

    logger.info(
        "Scan finished — open=%d closed=%d timeout=%d error=%d elapsed=%.2fs",
        counts["open"], counts["closed"], counts["timeout"], counts["error"], elapsed,
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{YELLOW}[!] Scan aborted by user.{RESET}\n")
        sys.exit(130)
