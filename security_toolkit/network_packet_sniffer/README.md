# 08 - Network Packet Sniffer

Captures and explains network packets using Scapy.

* **Live capture** - choose packet count, timeout, interface and an optional BPF filter (e.g. `tcp port 443`). Needs admin/root.
* **Analyse .pcap** - upload a capture file (e.g. from Wireshark). No special rights needed.
* Shows protocol chart, top talkers, a packet table (time, source, destination, ports, length, info) and CSV export.

Files
* `sniffer.py` - capture / parse functions, also works as a command-line tool
* `make_sample_pcap.py` - generates `sample_traffic.pcap` for a quick demo
* `app.py` - Streamlit interface

Run
```bash
python make_sample_pcap.py          # optional demo file
sudo streamlit run app.py           # live capture needs root (Linux/macOS)
streamlit run app.py                # fine if you only analyse pcap files
sudo python sniffer.py --count 20   # terminal mode
```

Windows users must install Npcap and run the terminal as Administrator for live capture.
