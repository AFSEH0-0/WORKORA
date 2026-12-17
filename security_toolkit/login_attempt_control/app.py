"""Streamlit app: Login Attempt Control System."""

import pandas as pd
import streamlit as st

from auth_system import MAX_ATTEMPTS, LoginControl

st.set_page_config(page_title="Login Attempt Control", page_icon="🚪")
st.title("🚪 Login Attempt Control System")
st.caption(f"{MAX_ATTEMPTS} wrong passwords lock the account. Repeated lockouts get longer.")

system = LoginControl()
tab_login, tab_register, tab_log = st.tabs(["Login", "Register", "Audit log"])

with tab_register:
    with st.form("register"):
        new_user = st.text_input("Choose a username")
        new_pass = st.text_input("Choose a password (8+ characters)", type="password")
        if st.form_submit_button("Create account"):
            ok, msg = system.register(new_user, new_pass)
            (st.success if ok else st.error)(msg)

with tab_login:
    user = st.text_input("Username", key="login_user")
    wait = system.seconds_locked(user) if user else 0
    if wait:
        st.error(f"🔒 This account is locked for another {wait} seconds.")
        if st.button("Refresh timer"):
            st.rerun()

    with st.form("login"):
        password = st.text_input("Password", type="password")
        if st.form_submit_button("Log in", type="primary"):
            ok, msg = system.login(user, password)
            if ok:
                st.success(msg)
                st.session_state["logged_in"] = user.strip().lower()
            else:
                st.error(msg)

    if st.session_state.get("logged_in"):
        st.info(f"Signed in as **{st.session_state['logged_in']}**")
        if st.button("Log out"):
            st.session_state.pop("logged_in")
            st.rerun()

with tab_log:
    log = system.audit_log()
    if log:
        st.dataframe(pd.DataFrame(log), use_container_width=True, hide_index=True)
    else:
        st.info("No events yet.")
