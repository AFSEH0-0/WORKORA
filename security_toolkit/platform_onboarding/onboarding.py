"""Logic for platform onboarding and offer letter acceptance.

Flow:  details -> offer letter -> accept / decline (with signature) -> saved record
"""

import json
import re
import uuid
from datetime import date, datetime, timedelta
from pathlib import Path

COMPANY_NAME = "Nimbus Tech Pvt. Ltd."
DEPARTMENTS = ["Engineering", "Security", "Design", "Marketing", "Human Resources", "Finance"]

DATA_FILE = Path(__file__).parent / "data" / "responses.json"
EMAIL_PATTERN = re.compile(r"^[\w.+-]+@[\w-]+(\.[\w-]+)+$")


def validate_details(details: dict) -> list:
    """Return a list of error messages (empty list = all good)."""
    errors = []
    if len(details.get("name", "").strip()) < 3:
        errors.append("Please enter your full name.")
    if not EMAIL_PATTERN.match(details.get("email", "").strip()):
        errors.append("Please enter a valid email address.")
    if not details.get("role", "").strip():
        errors.append("Job role is required.")
    if details.get("salary", 0) <= 0:
        errors.append("Salary must be greater than zero.")
    if details.get("start_date") and details["start_date"] < date.today():
        errors.append("Start date cannot be in the past.")
    return errors


def build_offer_letter(details: dict, issued: date = None) -> str:
    """Create the offer letter text from the candidate's details."""
    issued = issued or date.today()
    valid_until = issued + timedelta(days=7)
    return f"""{COMPANY_NAME}
Date: {issued:%d %B %Y}

Dear {details['name']},

We are delighted to offer you the position of {details['role']} in our
{details['department']} department.

Position   : {details['role']}
Department : {details['department']}
Start date : {details['start_date']:%d %B %Y}
Annual pay : {details['salary']:,.2f}

Terms
1. Your employment is subject to successful background verification.
2. You agree to follow the company's security and confidentiality policies.
3. A probation period of 3 months applies from the start date.
4. Either party may end the employment with 30 days written notice.

This offer is valid until {valid_until:%d %B %Y}. To accept, type your full
name as your digital signature and confirm the agreement on the platform.

Warm regards,
Human Resources
{COMPANY_NAME}
"""


def validate_acceptance(details: dict, signature: str, agreed: bool) -> list:
    errors = []
    if not agreed:
        errors.append("You must tick the box to confirm you agree to the terms.")
    if signature.strip().lower() != details["name"].strip().lower():
        errors.append("Signature must exactly match your full name.")
    return errors


def load_records() -> list:
    if not DATA_FILE.exists():
        return []
    try:
        return json.loads(DATA_FILE.read_text())
    except json.JSONDecodeError:
        return []


def save_response(details: dict, signature: str, status: str) -> dict:
    """Store an 'accepted' or 'declined' response and return the saved record."""
    record = {
        "id": uuid.uuid4().hex[:8].upper(),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status": status,
        "name": details["name"],
        "email": details["email"],
        "role": details["role"],
        "department": details["department"],
        "salary": details["salary"],
        "start_date": details["start_date"].isoformat(),
        "signature": signature if status == "accepted" else "",
    }
    records = load_records()
    records.append(record)
    DATA_FILE.parent.mkdir(exist_ok=True)
    DATA_FILE.write_text(json.dumps(records, indent=2))
    return record


def build_receipt(record: dict) -> str:
    return f"""OFFER RESPONSE RECEIPT
----------------------
Reference  : {record['id']}
Status     : {record['status'].upper()}
Recorded   : {record['timestamp']}
Candidate  : {record['name']} ({record['email']})
Role       : {record['role']} - {record['department']}
Start date : {record['start_date']}
Signature  : {record['signature'] or '-'}
"""
