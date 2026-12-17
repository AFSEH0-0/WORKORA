"""Streamlit app: File Protection Utility."""

import streamlit as st

import protector as fp

st.set_page_config(page_title="File Protection Utility", page_icon="🛡️")
st.title("🛡️ File Protection Utility")
st.caption("Lock files with a password, unlock them later, and check that a file has not been changed.")

tab_lock, tab_unlock, tab_hash = st.tabs(["🔒 Protect", "🔓 Unlock", "✔ Verify integrity"])

with tab_lock:
    file = st.file_uploader("Choose a file to protect", key="lock_file")
    pw1 = st.text_input("Password", type="password", key="pw1")
    pw2 = st.text_input("Confirm password", type="password", key="pw2")
    if st.button("Protect file", type="primary"):
        if not file:
            st.error("Please choose a file.")
        elif len(pw1) < 8:
            st.error("Use a password with at least 8 characters.")
        elif pw1 != pw2:
            st.error("Passwords do not match.")
        else:
            with st.spinner("Encrypting..."):
                blob = fp.protect(file.getvalue(), pw1, file.name)
            st.success("File protected. Keep your password safe - it cannot be recovered!")
            st.download_button("Download protected file", blob, file_name=file.name + fp.EXTENSION)
            st.code(f"SHA-256 of original: {fp.file_hash(file.getvalue())}", language=None)

with tab_unlock:
    locked = st.file_uploader("Choose a .protected file", key="unlock_file")
    pw = st.text_input("Password", type="password", key="unlock_pw")
    if st.button("Unlock file", type="primary"):
        if not locked or not pw:
            st.error("Choose a file and enter the password.")
        else:
            try:
                with st.spinner("Decrypting..."):
                    name, data = fp.unprotect(locked.getvalue(), pw)
            except ValueError as err:
                st.error(str(err))
            else:
                st.success(f"Unlocked '{name}' ({len(data):,} bytes).")
                st.download_button("Download original file", data, file_name=name)

with tab_hash:
    target = st.file_uploader("Choose a file", key="hash_file")
    algo = st.selectbox("Algorithm", ["sha256", "sha512", "sha1", "md5"])
    expected = st.text_input("Expected hash (optional - paste to compare)")
    if target:
        digest = fp.file_hash(target.getvalue(), algo)
        st.code(digest, language=None)
        if expected:
            if fp.verify_hash(target.getvalue(), expected, algo):
                st.success("Match - the file is unchanged.")
            else:
                st.error("No match - the file is different from the original!")
