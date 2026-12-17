"""Streamlit app: Network Packet Sniffer."""

import io

import pandas as pd
import streamlit as st

import sniffer

st.set_page_config(page_title="Network Packet Sniffer", page_icon="📡", layout="wide")
st.title("📡 Network Packet Sniffer")
st.warning("Capture traffic only on networks you own or are authorised to monitor.")


def show_results(rows: list):
    if not rows:
        st.info("No packets captured.")
        return
    df = pd.DataFrame(rows)

    c1, c2, c3 = st.columns(3)
    c1.metric("Packets", len(df))
    c2.metric("Total bytes", f"{df['length'].sum():,}")
    c3.metric("Unique sources", df["src"].replace("", pd.NA).nunique())

    left, right = st.columns(2)
    with left:
        st.subheader("Protocols")
        st.bar_chart(pd.Series(sniffer.protocol_counts(rows)))
    with right:
        st.subheader("Top talkers")
        st.table(pd.DataFrame(sniffer.top_talkers(rows), columns=["Source", "Packets"]))

    chosen = st.multiselect("Filter by protocol", sorted(df["protocol"].unique()), default=sorted(df["protocol"].unique()))
    view = df[df["protocol"].isin(chosen)]
    st.dataframe(view, use_container_width=True, hide_index=True)
    st.download_button("Download as CSV", view.to_csv(index=False), "packets.csv")


tab_live, tab_pcap = st.tabs(["Live capture", "Analyse .pcap file"])

with tab_live:
    st.write("Live capture needs administrator rights. Start the app with `sudo streamlit run app.py` "
             "(Linux/macOS) or from an Administrator terminal with Npcap installed (Windows).")
    c1, c2, c3 = st.columns(3)
    count = c1.number_input("Number of packets", 1, 500, 20)
    timeout = c2.number_input("Stop after (seconds)", 1, 120, 15)
    iface = c3.text_input("Interface (blank = default)")
    bpf = st.text_input("BPF filter (optional)", placeholder="tcp port 443")

    if st.button("Start capture", type="primary"):
        try:
            with st.spinner("Listening..."):
                st.session_state["live_rows"] = sniffer.capture_live(int(count), iface, bpf, int(timeout))
        except PermissionError:
            st.error("Permission denied - run the app as administrator / root.")
        except Exception as err:  # bad interface, bad filter, missing driver...
            st.error(f"Capture failed: {err}")
    if "live_rows" in st.session_state:
        show_results(st.session_state["live_rows"])

with tab_pcap:
    st.write("No admin rights needed. Run `python make_sample_pcap.py` to create a demo file.")
    upload = st.file_uploader("Upload a .pcap or .pcapng file", type=["pcap", "pcapng", "cap"])
    if upload:
        try:
            show_results(sniffer.read_pcap(io.BytesIO(upload.getvalue())))
        except Exception as err:
            st.error(f"Could not read that file: {err}")
