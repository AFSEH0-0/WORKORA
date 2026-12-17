"""Streamlit app: Password Strength Checker."""

import streamlit as st

from checker import check_password

st.set_page_config(page_title="Password Strength Checker", page_icon="🔐")
st.title("🔐 Password Strength Checker")
st.caption("Your password is analysed locally and is never stored or sent anywhere.")

show = st.checkbox("Show password")
password = st.text_input("Enter a password", type="default" if show else "password")

if password:
    result = check_password(password)

    st.progress(result["score"] / 100)
    c1, c2, c3 = st.columns(3)
    c1.metric("Score", f"{result['score']}/100")
    c2.metric("Strength", result["label"])
    c3.metric("Entropy", f"{result['entropy']} bits")
    st.write(f"⏱ Estimated time to crack (fast offline attack): **{result['crack_time']}**")

    st.subheader("Checks")
    for name, passed in result["checks"].items():
        st.write(("✅ " if passed else "❌ ") + name)

    if result["tips"]:
        st.subheader("How to improve")
        for tip in result["tips"]:
            st.write("• " + tip)
    else:
        st.success("Great password!")
else:
    st.info("Type a password above to see its strength.")
