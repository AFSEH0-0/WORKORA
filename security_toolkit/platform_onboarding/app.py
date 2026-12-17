"""Streamlit app: Platform Onboarding & Offer Letter Acceptance."""

from datetime import date, timedelta

import pandas as pd
import streamlit as st

import onboarding as ob

st.set_page_config(page_title="Platform Onboarding", page_icon="📝")
st.title("📝 Platform Onboarding")
st.caption(f"Welcome to {ob.COMPANY_NAME}. Complete the steps below to receive and respond to your offer letter.")

# Keep track of which step the user is on
st.session_state.setdefault("step", 1)
st.session_state.setdefault("details", {})
st.session_state.setdefault("record", None)

tab_flow, tab_records = st.tabs(["New hire onboarding", "HR: saved responses"])

with tab_flow:
    # ---------- Step 1: details ----------
    if st.session_state.step == 1:
        st.subheader("Step 1 of 3 - Your details")
        with st.form("details_form"):
            name = st.text_input("Full name")
            email = st.text_input("Email address")
            role = st.text_input("Job role", value="Software Engineer")
            department = st.selectbox("Department", ob.DEPARTMENTS)
            salary = st.number_input("Annual salary", min_value=0.0, value=600000.0, step=10000.0)
            start = st.date_input("Joining date", value=date.today() + timedelta(days=30))
            submitted = st.form_submit_button("Generate my offer letter")

        if submitted:
            details = dict(name=name, email=email, role=role, department=department,
                           salary=salary, start_date=start)
            errors = ob.validate_details(details)
            if errors:
                for e in errors:
                    st.error(e)
            else:
                st.session_state.details = details
                st.session_state.step = 2
                st.rerun()

    # ---------- Step 2: read and respond ----------
    elif st.session_state.step == 2:
        details = st.session_state.details
        st.subheader("Step 2 of 3 - Review and respond")
        st.text_area("Offer letter", ob.build_offer_letter(details), height=420, disabled=True)

        signature = st.text_input("Digital signature (type your full name)")
        agreed = st.checkbox("I have read and agree to the terms of this offer letter.")

        col1, col2, col3 = st.columns(3)
        if col1.button("✅ Accept offer", type="primary"):
            errors = ob.validate_acceptance(details, signature, agreed)
            if errors:
                for e in errors:
                    st.error(e)
            else:
                st.session_state.record = ob.save_response(details, signature.strip(), "accepted")
                st.session_state.step = 3
                st.rerun()
        if col2.button("❌ Decline offer"):
            st.session_state.record = ob.save_response(details, "", "declined")
            st.session_state.step = 3
            st.rerun()
        if col3.button("⬅ Edit details"):
            st.session_state.step = 1
            st.rerun()

    # ---------- Step 3: confirmation ----------
    else:
        record = st.session_state.record
        st.subheader("Step 3 of 3 - Done")
        if record["status"] == "accepted":
            st.success(f"Offer accepted! Welcome aboard, {record['name']}. Reference: {record['id']}")
            st.balloons()
        else:
            st.warning(f"Your decision to decline has been recorded. Reference: {record['id']}")
        receipt = ob.build_receipt(record)
        st.code(receipt)
        st.download_button("Download receipt", receipt, file_name=f"receipt_{record['id']}.txt")
        if st.button("Start over"):
            st.session_state.step = 1
            st.session_state.details = {}
            st.session_state.record = None
            st.rerun()

with tab_records:
    records = ob.load_records()
    if records:
        st.dataframe(pd.DataFrame(records), use_container_width=True)
    else:
        st.info("No responses saved yet.")
