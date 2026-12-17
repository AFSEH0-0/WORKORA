"""Streamlit app: Email Risk Analyzer."""

import streamlit as st

from email_analyzer import SAMPLE_PHISHING, analyze_email

st.set_page_config(page_title="Email Risk Analyzer", page_icon="📧")
st.title("📧 Email Risk Analyzer")
st.caption("Paste a full email with headers (best results) or just the message text, or upload an .eml file.")

uploaded = st.file_uploader("Upload .eml file (optional)", type=["eml", "txt"])
if st.button("Load sample phishing email"):
    st.session_state["email_text"] = SAMPLE_PHISHING
if uploaded:
    st.session_state["email_text"] = uploaded.getvalue().decode("utf-8", errors="ignore")

raw = st.text_area("Email content", key="email_text", height=280)

if st.button("Analyze", type="primary"):
    if not raw.strip():
        st.error("Please paste or upload an email first.")
    else:
        result = analyze_email(raw)
        color = {"Low": "🟢", "Medium": "🟠", "High": "🔴"}[result["level"]]

        st.progress(result["score"] / 100)
        c1, c2 = st.columns(2)
        c1.metric("Risk score", f"{result['score']}/100")
        c2.metric("Risk level", f"{color} {result['level']}")
        (st.success if result["level"] == "Low" else st.warning if result["level"] == "Medium" else st.error)(result["advice"])

        if result["sender"]:
            st.write(f"**From:** {result['sender']}  \n**Subject:** {result['subject']}")

        st.subheader("Warning signs found")
        if result["findings"]:
            for f in result["findings"]:
                st.write(f"**+{f['points']}  {f['title']}**  \n{f['detail']}")
        else:
            st.write("Nothing suspicious detected.")

        if result["urls"]:
            with st.expander("All links found"):
                for u in result["urls"]:
                    st.code(u, language=None)
