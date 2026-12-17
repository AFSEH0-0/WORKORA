# 02 - Password Strength Checker

Scores a password from 0-100 using:
* entropy (length x size of the character pool)
* a list of very common passwords
* penalties for repeated characters and simple sequences (`1234`, `abcd`, `qwer`)

It also estimates how long an offline attacker (10 billion guesses/second) would need and gives improvement tips.

Files
* `checker.py` - scoring logic (`check_password(password)`)
* `app.py` - Streamlit interface

Run: `streamlit run app.py`
