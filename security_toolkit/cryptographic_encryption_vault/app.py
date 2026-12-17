"""Streamlit app: Cryptographic Encryption Vault."""

import streamlit as st

import crypto_vault as cv

st.set_page_config(page_title="Encryption Vault", page_icon="🗝️")
st.title("🗝️ Cryptographic Encryption Vault")
st.caption("AES-256-GCM encryption with a password-derived key (PBKDF2-SHA256).")

tab_text, tab_file, tab_vault = st.tabs(["Text", "Files", "Secret vault"])

# ---------------- Text ----------------
with tab_text:
    mode = st.radio("Action", ["Encrypt", "Decrypt"], horizontal=True, key="text_mode")
    message = st.text_area("Message" if mode == "Encrypt" else "Encrypted text", height=150)
    pw = st.text_input("Password", type="password", key="text_pw")
    if st.button(mode + " text", type="primary"):
        if not message or not pw:
            st.error("Enter the text and a password.")
        else:
            try:
                if mode == "Encrypt":
                    st.text_area("Encrypted result (copy this)", cv.encrypt_text(message, pw), height=150)
                else:
                    st.success("Decrypted successfully:")
                    st.code(cv.decrypt_text(message, pw), language=None)
            except ValueError as err:
                st.error(str(err))

# ---------------- Files ----------------
with tab_file:
    action = st.radio("Action", ["Encrypt", "Decrypt"], horizontal=True, key="file_mode")
    upload = st.file_uploader("Choose a file", key="vault_file")
    fpw = st.text_input("Password", type="password", key="file_pw")
    if st.button(action + " file", type="primary"):
        if not upload or not fpw:
            st.error("Choose a file and enter a password.")
        else:
            try:
                if action == "Encrypt":
                    out = cv.encrypt_bytes(upload.getvalue(), fpw)
                    st.download_button("Download encrypted file", out, upload.name + ".enc")
                else:
                    out = cv.decrypt_bytes(upload.getvalue(), fpw)
                    name = upload.name[:-4] if upload.name.endswith(".enc") else "decrypted_" + upload.name
                    st.download_button("Download decrypted file", out, name)
                st.success("Done.")
            except ValueError as err:
                st.error(str(err))

# ---------------- Vault ----------------
with tab_vault:
    if "vault" not in st.session_state:
        first_time = not cv.Vault.exists()
        st.write("Create a master password for your new vault." if first_time else "Enter your master password to unlock the vault.")
        master = st.text_input("Master password", type="password", key="master")
        if st.button("Create vault" if first_time else "Unlock vault", type="primary"):
            if first_time and len(master) < 8:
                st.error("Use at least 8 characters for the master password.")
            else:
                try:
                    st.session_state["vault"] = cv.Vault(master)
                    if first_time:
                        st.session_state["vault"]._save()
                    st.rerun()
                except ValueError as err:
                    st.error(str(err))
    else:
        vault = st.session_state["vault"]
        st.success("Vault unlocked.")

        with st.form("add_secret", clear_on_submit=True):
            name = st.text_input("Secret name (e.g. Email login)")
            secret = st.text_area("Secret value")
            if st.form_submit_button("Save secret"):
                try:
                    vault.set(name, secret)
                    st.success(f"Saved '{name}'.")
                except ValueError as err:
                    st.error(str(err))

        st.subheader("Stored secrets")
        if not vault.names():
            st.info("The vault is empty.")
        for item in vault.names():
            with st.expander(item):
                if st.checkbox("Reveal", key=f"show_{item}"):
                    st.code(vault.get(item), language=None)
                if st.button("Delete", key=f"del_{item}"):
                    vault.delete(item)
                    st.rerun()

        if st.button("Lock vault"):
            del st.session_state["vault"]
            st.rerun()
