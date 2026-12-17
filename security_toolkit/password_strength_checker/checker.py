"""Password strength checker logic (no external libraries needed)."""

import math
import re
import string

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123", "password1",
    "111111", "iloveyou", "admin", "welcome", "letmein", "monkey", "dragon",
    "football", "login", "passw0rd", "master", "qwerty123", "1q2w3e4r", "sunshine",
}

SEQUENCES = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"]

GUESSES_PER_SECOND = 10_000_000_000  # a fast offline attacker


def character_pool_size(password: str) -> int:
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[%s]" % re.escape(string.punctuation), password):
        pool += len(string.punctuation)
    if re.search(r"\s", password):
        pool += 1
    return pool


def calculate_entropy(password: str) -> float:
    """Entropy in bits = length * log2(size of character pool)."""
    pool = character_pool_size(password)
    return len(password) * math.log2(pool) if pool else 0.0


def has_sequence(password: str, length: int = 4) -> bool:
    lowered = password.lower()
    for seq in SEQUENCES:
        for i in range(len(seq) - length + 1):
            chunk = seq[i:i + length]
            if chunk in lowered or chunk[::-1] in lowered:
                return True
    return False


def crack_time(entropy: float) -> str:
    seconds = (2 ** entropy) / 2 / GUESSES_PER_SECOND
    if seconds < 1:
        return "instantly"
    units = [("year", 31_536_000), ("day", 86_400), ("hour", 3600), ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "year" and value > 1e9:
                return "billions of years"
            return f"{value:,.0f} {name}{'s' if value >= 1.5 else ''}"
    return "instantly"


def check_password(password: str) -> dict:
    """Analyse a password and return score, label, entropy, checks and tips."""
    checks = {
        "At least 8 characters": len(password) >= 8,
        "At least 12 characters": len(password) >= 12,
        "Has lowercase letters": bool(re.search(r"[a-z]", password)),
        "Has uppercase letters": bool(re.search(r"[A-Z]", password)),
        "Has numbers": bool(re.search(r"\d", password)),
        "Has symbols": bool(re.search(r"[^\w\s]|_", password)),
        "Not a commonly used password": password.lower() not in COMMON_PASSWORDS,
        "No long repeated characters (aaa)": not re.search(r"(.)\1{2,}", password),
        "No simple sequences (abcd, 1234, qwer)": not has_sequence(password),
    }

    entropy = calculate_entropy(password)
    score = min(entropy, 100)

    # Penalties
    if not checks["No long repeated characters (aaa)"]:
        score -= 10
    if not checks["No simple sequences (abcd, 1234, qwer)"]:
        score -= 15
    if len(password) < 8:
        score = min(score, 30)
    if not checks["Not a commonly used password"]:
        score = min(score, 5)
    score = max(0, round(score))

    if score < 30:
        label = "Very weak"
    elif score < 50:
        label = "Weak"
    elif score < 70:
        label = "Fair"
    elif score < 85:
        label = "Strong"
    else:
        label = "Very strong"

    tips = []
    if not checks["At least 12 characters"]:
        tips.append("Use 12 or more characters - length matters most.")
    if not checks["Has uppercase letters"] or not checks["Has lowercase letters"]:
        tips.append("Mix uppercase and lowercase letters.")
    if not checks["Has numbers"]:
        tips.append("Add some numbers.")
    if not checks["Has symbols"]:
        tips.append("Add symbols such as ! @ # $ %.")
    if not checks["Not a commonly used password"]:
        tips.append("This is a very common password - attackers try it first. Pick something unique.")
    if not checks["No long repeated characters (aaa)"] or not checks["No simple sequences (abcd, 1234, qwer)"]:
        tips.append("Avoid repeated characters and sequences like 1234 or abcd.")
    if not tips and score < 85:
        tips.append("Consider a longer passphrase of 4+ random words.")

    return {
        "score": score,
        "label": label,
        "entropy": round(entropy, 1),
        "crack_time": crack_time(entropy) if password else "instantly",
        "checks": checks,
        "tips": tips,
    }
