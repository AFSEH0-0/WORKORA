# 04 - Email Risk Analyzer

Gives an email a risk score (0-100) and lists each warning sign found.

What it checks
* Sender: Reply-To mismatch, brand impersonation, failed SPF / DKIM / DMARC
* Wording: urgent threats, requests for passwords / card numbers, generic greetings
* Links: IP addresses, URL shorteners, odd domain endings, `http://`, `@` tricks, punycode, link text that does not match the real destination
* Attachments: executables, macro documents, double extensions (`invoice.pdf.exe`)

Files
* `email_analyzer.py` - `analyze_email(raw_text)`
* `app.py` - Streamlit interface (has a sample phishing email button)

Run: `streamlit run app.py`
