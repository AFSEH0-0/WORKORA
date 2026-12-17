"""Cryptographic encryption vault.

Uses AES-256-GCM (authenticated encryption) with a key derived from the
password using PBKDF2-SHA256.

Encrypted blob layout:  salt (16 bytes) | nonce (12 bytes) | ciphertext + auth tag
"""

import base64
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
NONCE_SIZE = 12
ITERATIONS = 480_000
VAULT_FILE = Path(__file__).parent / "data" / "vault.bin"


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return kdf.derive(password.encode())


def encrypt_bytes(data: bytes, password: str) -> bytes:
    if not password:
        raise ValueError("Password cannot be empty.")
    salt, nonce = os.urandom(SALT_SIZE), os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(derive_key(password, salt)).encrypt(nonce, data, None)
    return salt + nonce + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    if len(blob) < SALT_SIZE + NONCE_SIZE + 16:
        raise ValueError("Encrypted data is too short or damaged.")
    salt = blob[:SALT_SIZE]
    nonce = blob[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = blob[SALT_SIZE + NONCE_SIZE:]
    try:
        return AESGCM(derive_key(password, salt)).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise ValueError("Wrong password, or the data has been tampered with.")


def encrypt_text(text: str, password: str) -> str:
    """Encrypt text and return a base64 string that is easy to copy and share."""
    return base64.urlsafe_b64encode(encrypt_bytes(text.encode(), password)).decode()


def decrypt_text(token: str, password: str) -> str:
    try:
        blob = base64.urlsafe_b64decode(token.strip().encode())
    except Exception:
        raise ValueError("That is not valid encrypted text.")
    return decrypt_bytes(blob, password).decode()


class Vault:
    """A password-protected store of named secrets, kept in one encrypted file."""

    def __init__(self, password: str, path: Path = VAULT_FILE):
        self.path = Path(path)
        self.password = password
        self.entries = {}
        if self.path.exists():
            # Raises ValueError if the password is wrong
            self.entries = json.loads(decrypt_bytes(self.path.read_bytes(), password))

    @staticmethod
    def exists(path: Path = VAULT_FILE) -> bool:
        return Path(path).exists()

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(encrypt_bytes(json.dumps(self.entries).encode(), self.password))

    def set(self, name: str, secret: str):
        if not name.strip():
            raise ValueError("Give the secret a name.")
        self.entries[name.strip()] = secret
        self._save()

    def get(self, name: str) -> str:
        return self.entries[name]

    def delete(self, name: str):
        self.entries.pop(name, None)
        self._save()

    def names(self) -> list:
        return sorted(self.entries)
