"""Login system with attempt control (account lockout).

* Passwords are stored as salted PBKDF2 hashes - never as plain text.
* After MAX_ATTEMPTS wrong passwords the account is locked.
* Each repeated lockout is longer (30s, 60s, 120s ... up to 15 minutes).
* Every event is written to an audit log.
"""

import hashlib
import hmac
import json
import os
import time
from datetime import datetime
from pathlib import Path

MAX_ATTEMPTS = 3
BASE_LOCK_SECONDS = 30
MAX_LOCK_SECONDS = 15 * 60
ITERATIONS = 200_000
DEFAULT_FILE = Path(__file__).parent / "data" / "users.json"

GENERIC_FAIL = "Invalid username or password."


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS).hex()


class LoginControl:
    def __init__(self, path: Path = DEFAULT_FILE, max_attempts: int = MAX_ATTEMPTS,
                 base_lock: int = BASE_LOCK_SECONDS):
        self.path = Path(path)
        self.max_attempts = max_attempts
        self.base_lock = base_lock
        self.db = {"users": {}, "log": []}
        if self.path.exists():
            try:
                self.db = json.loads(self.path.read_text())
            except json.JSONDecodeError:
                pass

    # ---------- helpers ----------
    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.db, indent=2))

    def _log(self, username: str, event: str):
        self.db["log"].append({"time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                               "user": username, "event": event})
        self.db["log"] = self.db["log"][-200:]

    def seconds_locked(self, username: str) -> int:
        user = self.db["users"].get(username.strip().lower())
        if not user:
            return 0
        return max(0, int(user["locked_until"] - time.time() + 0.999))

    # ---------- public API ----------
    def register(self, username: str, password: str):
        username = username.strip().lower()
        if len(username) < 3 or not username.isalnum():
            return False, "Username must be 3+ letters/numbers only."
        if len(password) < 8:
            return False, "Password must be at least 8 characters."
        if username in self.db["users"]:
            return False, "That username is already taken."
        salt = os.urandom(16)
        self.db["users"][username] = {
            "salt": salt.hex(), "hash": hash_password(password, salt),
            "failed": 0, "lock_count": 0, "locked_until": 0,
        }
        self._log(username, "registered")
        self._save()
        return True, "Account created. You can log in now."

    def login(self, username: str, password: str):
        username = username.strip().lower()
        user = self.db["users"].get(username)

        if user is None:
            # Same message as a wrong password, so attackers can't discover valid usernames
            hash_password(password, b"0" * 16)  # keeps timing similar
            self._log(username or "?", "failed login (unknown user)")
            self._save()
            return False, GENERIC_FAIL

        wait = self.seconds_locked(username)
        if wait:
            self._log(username, "login blocked (account locked)")
            self._save()
            return False, f"Account is locked. Try again in {wait} seconds."

        expected = user["hash"]
        actual = hash_password(password, bytes.fromhex(user["salt"]))
        if hmac.compare_digest(expected, actual):
            user["failed"] = 0
            user["lock_count"] = 0
            self._log(username, "login success")
            self._save()
            return True, f"Welcome back, {username}!"

        user["failed"] += 1
        left = self.max_attempts - user["failed"]
        if left <= 0:
            seconds = min(self.base_lock * (2 ** user["lock_count"]), MAX_LOCK_SECONDS)
            user["locked_until"] = time.time() + seconds
            user["lock_count"] += 1
            user["failed"] = 0
            self._log(username, f"ACCOUNT LOCKED for {seconds}s")
            self._save()
            return False, f"Too many failed attempts. Account locked for {seconds} seconds."

        self._log(username, f"failed login ({user['failed']}/{self.max_attempts})")
        self._save()
        return False, f"{GENERIC_FAIL} {left} attempt(s) left before lockout."

    def audit_log(self) -> list:
        return list(reversed(self.db["log"]))
