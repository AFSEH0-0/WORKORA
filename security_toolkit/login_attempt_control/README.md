# 06 - Login Attempt Control System

A small register / login system that defends against password guessing.

* Passwords are stored as salted PBKDF2-SHA256 hashes in `data/users.json`.
* 3 wrong passwords lock the account for 30 s; each further lockout doubles the time (max 15 min).
* A successful login resets the counters.
* Unknown users get the same error message as wrong passwords (no username discovery).
* An audit log shows registrations, failures, lockouts and logins.

Files
* `auth_system.py` - `LoginControl` class (`register`, `login`, `seconds_locked`, `audit_log`)
* `app.py` - Streamlit interface

Run: `streamlit run app.py`
