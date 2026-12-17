# 05 - File Protection Utility

* **Protect** - encrypts any file with a password (PBKDF2 key + Fernet/AES). The original file name is stored inside the encrypted data.
* **Unlock** - restores the original file. A wrong password or a modified file is rejected.
* **Verify integrity** - shows SHA-256 / SHA-512 / SHA-1 / MD5 hashes and compares with an expected value.

Files
* `protector.py` - `protect`, `unprotect`, `file_hash`, `verify_hash`
* `app.py` - Streamlit interface

Run: `streamlit run app.py`

Passwords cannot be recovered. If you forget it, the file stays locked.
