# 01 - Platform Onboarding & Offer Letter Acceptance

A 3-step onboarding flow:

1. The new hire enters their details (validated).
2. An offer letter is generated. They accept (typed signature + checkbox) or decline.
3. A receipt is shown and can be downloaded. Every response is saved to `data/responses.json` and visible in the HR tab.

Files
* `onboarding.py` - validation, letter text, saving records
* `app.py` - Streamlit interface

Run: `streamlit run app.py`
