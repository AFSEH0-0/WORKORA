"""Network packet sniffer built on Scapy.

Can be used from the Streamlit app or directly in a terminal:
    sudo python sniffer.py --count 20
    sudo python sniffer.py --count 50 --filter "tcp port 443" --iface eth0
"""

import argparse
from collections import Counter
from datetime import datetime

from scapy.all import ARP, ICMP, IP, TCP, UDP, IPv6, rdpcap, sniff

WELL_KNOWN = {53: "DNS", 80: "HTTP", 443: "HTTPS", 22: "SSH", 21: "FTP", 25: "SMTP", 123: "NTP", 67: "DHCP", 68: "DHCP"}


def summarize(pkt) -> dict:
    """Turn a Scapy packet into a flat, table-friendly dictionary."""
    row = {
        "time": datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3],
        "src": "", "dst": "", "protocol": "Other", "src_port": "", "dst_port": "",
        "length": len(pkt), "info": pkt.summary(),
    }

    if pkt.haslayer(ARP):
        row.update(src=pkt[ARP].psrc, dst=pkt[ARP].pdst, protocol="ARP")
        return row

    if pkt.haslayer(IP):
        row.update(src=pkt[IP].src, dst=pkt[IP].dst, protocol="IP")
    elif pkt.haslayer(IPv6):
        row.update(src=pkt[IPv6].src, dst=pkt[IPv6].dst, protocol="IPv6")

    if pkt.haslayer(TCP):
        row.update(protocol="TCP", src_port=pkt[TCP].sport, dst_port=pkt[TCP].dport)
    elif pkt.haslayer(UDP):
        row.update(protocol="UDP", src_port=pkt[UDP].sport, dst_port=pkt[UDP].dport)
    elif pkt.haslayer(ICMP):
        row.update(protocol="ICMP")

    # Add a friendly service name when the port is well known
    for port in (row["dst_port"], row["src_port"]):
        if port in WELL_KNOWN:
            row["info"] = f"[{WELL_KNOWN[port]}] " + row["info"]
            break
    return row


def capture_live(count: int = 20, iface: str = None, bpf_filter: str = "", timeout: int = 30) -> list:
    """Capture packets from the network. Needs administrator / root rights."""
    packets = sniff(count=count, iface=iface or None, filter=bpf_filter or None, timeout=timeout)
    return [summarize(p) for p in packets]


def read_pcap(path_or_file) -> list:
    """Read packets from a .pcap / .pcapng file (no special rights needed)."""
    return [summarize(p) for p in rdpcap(path_or_file)]


def protocol_counts(rows: list) -> dict:
    return dict(Counter(r["protocol"] for r in rows))


def top_talkers(rows: list, n: int = 5) -> list:
    return Counter(r["src"] for r in rows if r["src"]).most_common(n)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simple packet sniffer")
    parser.add_argument("--count", type=int, default=10, help="number of packets to capture")
    parser.add_argument("--iface", default=None, help="network interface (default: automatic)")
    parser.add_argument("--filter", default="", help="BPF filter, e.g. 'tcp port 80'")
    parser.add_argument("--pcap", default=None, help="read from a pcap file instead of the network")
    args = parser.parse_args()

    rows = read_pcap(args.pcap) if args.pcap else capture_live(args.count, args.iface, args.filter)
    print(f"{'TIME':<13}{'PROTO':<7}{'SOURCE':<40}{'DESTINATION':<40}{'LEN':>5}")
    for r in rows:
        src = f"{r['src']}:{r['src_port']}" if r["src_port"] != "" else r["src"]
        dst = f"{r['dst']}:{r['dst_port']}" if r["dst_port"] != "" else r["dst"]
        print(f"{r['time']:<13}{r['protocol']:<7}{src:<40}{dst:<40}{r['length']:>5}")
    print("\nProtocols:", protocol_counts(rows))
