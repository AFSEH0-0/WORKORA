"""Port status checker: tests TCP ports using plain sockets."""

import socket
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
    995: "POP3S", 1433: "MS SQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8501: "Streamlit", 27017: "MongoDB",
}


def parse_ports(text: str) -> list:
    """Turn '22, 80, 8000-8005' into a sorted list of ports. Raises ValueError if invalid."""
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = (int(x) for x in part.split("-", 1))
            if start > end:
                raise ValueError(f"Bad range: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    if not ports:
        raise ValueError("No ports given")
    if min(ports) < 1 or max(ports) > 65535:
        raise ValueError("Ports must be between 1 and 65535")
    if len(ports) > 2000:
        raise ValueError("Please scan at most 2000 ports at a time")
    return sorted(ports)


def check_port(host: str, port: int, timeout: float = 1.0) -> str:
    """Return 'open', 'closed' (refused) or 'filtered' (no answer / timeout)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            code = sock.connect_ex((host, port))
        if code == 0:
            return "open"
        if code in (111, 61, 10061):  # connection refused (Linux, macOS, Windows)
            return "closed"
        return "filtered"
    except socket.timeout:
        return "filtered"
    except OSError:
        return "filtered"


def scan_ports(host: str, ports: list, timeout: float = 1.0, workers: int = 100) -> list:
    """Scan many ports in parallel. Returns a list of result dictionaries."""
    ip = socket.gethostbyname(host)  # raises socket.gaierror for unknown hosts

    def work(port):
        return {
            "port": port,
            "service": COMMON_PORTS.get(port, "unknown"),
            "status": check_port(ip, port, timeout),
        }

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(work, ports))
