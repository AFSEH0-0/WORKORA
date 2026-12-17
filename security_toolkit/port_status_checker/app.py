"""Streamlit app: Port Status Checker."""

import socket

import pandas as pd
import streamlit as st

from port_checker import COMMON_PORTS, parse_ports, scan_ports

st.set_page_config(page_title="Port Status Checker", page_icon="🔌")
st.title("🔌 Port Status Checker")
st.warning("Only scan hosts that you own or have permission to test.")

host = st.text_input("Host name or IP address", value="127.0.0.1")
mode = st.radio("What to scan?", ["Common ports", "Custom ports"], horizontal=True)

if mode == "Common ports":
    ports_text = ",".join(str(p) for p in COMMON_PORTS)
    st.caption("Ports: " + ", ".join(f"{p} ({s})" for p, s in COMMON_PORTS.items()))
else:
    ports_text = st.text_input("Ports (e.g. 22, 80, 8000-8010)", value="22,80,443,8501")

timeout = st.slider("Timeout per port (seconds)", 0.2, 5.0, 1.0, 0.1)

if st.button("Scan", type="primary"):
    try:
        ports = parse_ports(ports_text)
        with st.spinner(f"Scanning {len(ports)} port(s) on {host}..."):
            results = scan_ports(host.strip(), ports, timeout)
    except ValueError as err:
        st.error(f"Invalid ports: {err}")
    except socket.gaierror:
        st.error("Could not resolve that host name.")
    else:
        df = pd.DataFrame(results)
        counts = df["status"].value_counts()
        c1, c2, c3 = st.columns(3)
        c1.metric("Open", int(counts.get("open", 0)))
        c2.metric("Closed", int(counts.get("closed", 0)))
        c3.metric("Filtered / timeout", int(counts.get("filtered", 0)))

        show_all = st.checkbox("Show closed and filtered ports too", value=len(ports) <= 30)
        view = df if show_all else df[df["status"] == "open"]
        st.dataframe(view, use_container_width=True, hide_index=True)
        st.download_button("Download results (CSV)", df.to_csv(index=False), "port_scan.csv")
