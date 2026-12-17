"""Creates sample_traffic.pcap so you can try the analyzer without sniffing a real network.

Run:  python make_sample_pcap.py
"""

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, wrpcap

packets = [
    Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=51234, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com")),
    Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=51500, dport=80, flags="S"),
    Ether() / IP(src="93.184.216.34", dst="192.168.1.10") / TCP(sport=80, dport=51500, flags="SA"),
    Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=51500, dport=80, flags="A"),
    Ether() / IP(src="192.168.1.10", dst="142.250.80.46") / TCP(sport=51600, dport=443, flags="S"),
    Ether() / IP(src="192.168.1.22", dst="192.168.1.1") / ICMP(),
    Ether() / IP(src="192.168.1.1", dst="192.168.1.22") / ICMP(type=0),
    Ether() / IP(src="192.168.1.10", dst="10.0.0.5") / TCP(sport=40000, dport=22, flags="S"),
    Ether() / ARP(op=1, psrc="192.168.1.5", pdst="192.168.1.1"),
    Ether() / IP(src="192.168.1.10", dst="129.6.15.28") / UDP(sport=123, dport=123),
]

wrpcap("sample_traffic.pcap", packets)
print(f"Wrote sample_traffic.pcap with {len(packets)} packets")
