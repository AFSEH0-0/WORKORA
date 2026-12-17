# 07 - Cryptographic Encryption Vault

* **Text** - encrypt a message into a copyable string, or decrypt one.
* **Files** - encrypt any file to `.enc` and decrypt it back.
* **Secret vault** - a master-password-protected store of named secrets, saved fully encrypted in `data/vault.bin`.

Security design
* AES-256-GCM (encryption + tamper detection)
* Key derived with PBKDF2-SHA256 (480,000 iterations) and a random salt per encryption
* Random nonce for every encryption

Files
* `crypto_vault.py` - `encrypt_bytes`, `decrypt_bytes`, `encrypt_text`, `decrypt_text`, `Vault`
* `app.py` - Streamlit interface

Run: `streamlit run app.py`

If you forget the master password the data cannot be recovered.
