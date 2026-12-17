"""Email risk analyzer: looks for common phishing / malware warning signs.

Paste either a full raw email (with headers) or just the message text.
Every suspicious sign adds points; the total (max 100) decides the risk level.
"""

import re
from email import message_from_string, policy
from email.utils import parseaddr
from urllib.parse import urlparse

URGENT_WORDS = [
    "urgent", "immediately", "act now", "within 24 hours", "final notice",
    "account suspended", "account will be closed", "limited time", "last warning", "expires today",
]
SENSITIVE_REQUESTS = [
    "password", "verify your account", "confirm your identity", "credit card", "card number",
    "bank account", "social security", "ssn", "otp", "one-time code", "pin number", "login details",
]
GENERIC_GREETINGS = ["dear customer", "dear user", "dear client", "dear account holder", "dear sir/madam"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".work", ".gq", ".tk", ".ml", ".cf", ".zip", ".country")
RISKY_EXTENSIONS = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".jar", ".msi", ".ps1", ".iso", ".docm", ".xlsm", ".lnk")
BRANDS = ["paypal", "microsoft", "google", "amazon", "apple", "netflix", "facebook", "instagram", "bank"]

URL_REGEX = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
ANCHOR_REGEX = re.compile(r'<a\s[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
IP_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(">") if "@" in address else ""


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _parse(raw: str):
    """Return (headers dict, body text, list of attachment names)."""
    msg = message_from_string(raw, policy=policy.default)
    has_headers = bool(msg.get("From") or msg.get("Subject"))
    if not has_headers:
        return {}, raw, []

    headers = {k: str(msg.get(k, "")) for k in
               ("From", "Reply-To", "Return-Path", "Subject", "Authentication-Results", "Received-SPF")}
    attachments = [p.get_filename() for p in msg.walk() if p.get_filename()]

    body = ""
    try:
        part = msg.get_body(preferencelist=("html", "plain"))
        body = part.get_content() if part else ""
    except Exception:
        body = msg.get_payload() if isinstance(msg.get_payload(), str) else ""
    return headers, body, attachments


def analyze_email(raw: str) -> dict:
    headers, body, attachments = _parse(raw)
    findings = []  # (points, title, detail)

    def add(points, title, detail):
        findings.append({"points": points, "title": title, "detail": detail})

    text = f"{headers.get('Subject', '')}\n{body}".lower()

    # ----- Header checks -----
    sender_name, sender_addr = parseaddr(headers.get("From", ""))
    sender_domain = _domain(sender_addr)
    if headers:
        _, reply_addr = parseaddr(headers.get("Reply-To", ""))
        if reply_addr and _domain(reply_addr) != sender_domain:
            add(20, "Reply-To differs from sender", f"Mail from {sender_domain} but replies go to {_domain(reply_addr)}.")

        for brand in BRANDS:
            if brand in sender_name.lower() and brand not in sender_domain:
                add(25, "Possible brand impersonation", f"Display name mentions '{brand}' but the address is @{sender_domain}.")
                break

        auth = (headers.get("Authentication-Results", "") + " " + headers.get("Received-SPF", "")).lower()
        for check in ("spf", "dkim", "dmarc"):
            if re.search(rf"{check}=(fail|softfail|none)", auth) or (check == "spf" and "received-spf: fail" in auth):
                add(15, f"{check.upper()} check failed", f"The {check.upper()} result suggests the sender may be forged.")

        subject = headers.get("Subject", "")
        if len(subject) > 8 and subject.isupper():
            add(5, "Subject is ALL CAPS", "Shouting subjects are a common spam trick.")

    # ----- Wording checks -----
    urgent = [w for w in URGENT_WORDS if w in text]
    if urgent:
        add(min(5 * len(urgent), 15), "Urgent / threatening language", "Found: " + ", ".join(urgent))
    sensitive = [w for w in SENSITIVE_REQUESTS if w in text]
    if sensitive:
        add(min(8 * len(sensitive), 20), "Asks for sensitive information", "Found: " + ", ".join(sensitive))
    greeting = [g for g in GENERIC_GREETINGS if g in text]
    if greeting:
        add(5, "Generic greeting", f"'{greeting[0]}' - real companies usually use your name.")

    # ----- Link checks -----
    urls = list(dict.fromkeys(URL_REGEX.findall(body)))
    for url in urls:
        host = _host(url)
        if IP_REGEX.match(host):
            add(20, "Link uses an IP address", url)
        if host in SHORTENERS:
            add(10, "Shortened link hides the destination", url)
        if host.endswith(SUSPICIOUS_TLDS):
            add(10, "Link uses a suspicious domain ending", url)
        if url.lower().startswith("http://"):
            add(5, "Link is not encrypted (http)", url)
        if "@" in urlparse(url).netloc:
            add(15, "Link contains '@' trick", url)
        if "xn--" in host:
            add(15, "Link uses punycode (lookalike characters)", url)
        if host.count(".") >= 4:
            add(5, "Link has many subdomains", url)

    for href, shown in ANCHOR_REGEX.findall(body):
        shown_text = re.sub(r"<[^>]+>", "", shown).strip()
        if shown_text.lower().startswith(("http", "www.")):
            shown_host = _host(shown_text if shown_text.startswith("http") else "http://" + shown_text)
            if shown_host and shown_host != _host(href):
                add(25, "Link text does not match the real link", f"Shows {shown_host} but opens {_host(href)}.")

    # ----- Attachments -----
    for name in attachments:
        lower = name.lower()
        if re.search(r"\.\w{2,4}\.(exe|scr|js|vbs|bat|cmd|jar|lnk)$", lower):
            add(25, "Double file extension", name)
        elif lower.endswith(RISKY_EXTENSIONS):
            add(25, "Risky attachment type", name)

    score = min(100, sum(f["points"] for f in findings))
    level = "Low" if score < 25 else "Medium" if score < 55 else "High"
    advice = {
        "Low": "Looks mostly safe, but stay careful with links and attachments.",
        "Medium": "Be cautious. Verify the sender through another channel before clicking anything.",
        "High": "Likely phishing or malware. Do not click links, open attachments or reply. Report and delete it.",
    }[level]

    return {
        "score": score, "level": level, "advice": advice, "findings": findings,
        "urls": urls, "attachments": attachments, "sender": sender_addr, "subject": headers.get("Subject", ""),
    }


SAMPLE_PHISHING = """From: "PayPal Support" <security@paypa1-alerts.xyz>
Reply-To: helpdesk@mail-collector.top
Subject: URGENT: Your account will be closed
Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail
Content-Type: text/html

<p>Dear customer,</p>
<p>We noticed unusual activity. Act now and verify your account within 24 hours or your account will be closed.
Please confirm your password and credit card number.</p>
<p><a href="http://192.168.4.12/login">https://www.paypal.com/secure</a></p>
<p>Or use this link: http://bit.ly/3xYzAbC</p>
"""
