# Python Security Toolkit

Eight small, beginner-friendly tools. Each one lives in its own folder and has a Streamlit interface (`app.py`) plus a plain Python module with the real logic (so you can read it or import it separately).

| # | Folder | What it does |
|---|--------|--------------|
| 1 | `platform_onboarding` | New-hire form, offer letter generation, accept / decline with signature, saved records |
| 2 | `password_strength_checker` | Scores a password, estimates entropy and crack time, gives tips |
| 3 | `port_status_checker` | Checks whether TCP ports are open / closed / filtered |
| 4 | `email_risk_analyzer` | Scans an email (headers, links, attachments, wording) for phishing signs |
| 5 | `file_protection_utility` | Password-protect (encrypt) / unlock files and verify file hashes |
| 6 | `login_attempt_control` | Register / login with hashed passwords and lockout after failed attempts |
| 7 | `cryptographic_encryption_vault` | Encrypt text and files, plus an encrypted secrets vault |
| 8 | `network_packet_sniffer` | Capture live packets or analyse a `.pcap` file |

## Setup

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Run any tool

```bash
cd 01_platform_onboarding
streamlit run app.py
```

Replace the folder name with the tool you want. Each folder also has its own `README.md`.

## Notes

* Only scan ports / capture packets on machines and networks you own or have permission to test.
* Live packet capture usually needs administrator rights (`sudo` on Linux/macOS, "Run as administrator" on Windows, plus Npcap on Windows).
* The tools use well-known libraries (`cryptography`, `hashlib`, `scapy`) instead of home-made crypto.
