"""File protection utility: password-based encryption plus hash checks.

Protected file layout:  MAGIC (4 bytes) | salt (16 bytes) | Fernet token
The Fernet token holds: filename length (2 bytes) | filename | file data
Fernet = AES-128-CBC + HMAC, so tampering or a wrong password is detected.
"""

import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"FPU1"
SALT_SIZE = 16
ITERATIONS = 480_000
EXTENSION = ".protected"


def derive_key(password: str, salt: bytes) -> bytes:
    """Stretch a password into a 32-byte key using PBKDF2."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def protect(data: bytes, password: str, filename: str) -> bytes:
    if not password:
        raise ValueError("Password cannot be empty.")
    salt = os.urandom(SALT_SIZE)
    name = filename.encode()
    payload = len(name).to_bytes(2, "big") + name + data
    return MAGIC + salt + Fernet(derive_key(password, salt)).encrypt(payload)


def unprotect(blob: bytes, password: str):
    """Return (original_filename, data). Raises ValueError for bad file or wrong password."""
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + SALT_SIZE:
        raise ValueError("This is not a file created by this utility.")
    salt = blob[len(MAGIC):len(MAGIC) + SALT_SIZE]
    token = blob[len(MAGIC) + SALT_SIZE:]
    try:
        payload = Fernet(derive_key(password, salt)).decrypt(token)
    except InvalidToken:
        raise ValueError("Wrong password, or the file has been modified.")
    name_len = int.from_bytes(payload[:2], "big")
    return payload[2:2 + name_len].decode(), payload[2 + name_len:]


def file_hash(data: bytes, algorithm: str = "sha256") -> str:
    return hashlib.new(algorithm, data).hexdigest()


def verify_hash(data: bytes, expected: str, algorithm: str = "sha256") -> bool:
    return file_hash(data, algorithm) == expected.strip().lower()
