# 03 - Port Status Checker

Tests TCP ports on a host and reports each as:
* **open** - connection accepted
* **closed** - connection refused
* **filtered** - no reply before the timeout (often a firewall)

Supports common-port scans, custom lists and ranges (`22,80,8000-8010`), runs in parallel threads, and exports CSV.

Files
* `port_checker.py` - `parse_ports`, `check_port`, `scan_ports`
* `app.py` - Streamlit interface

Run: `streamlit run app.py`

Only scan systems you are allowed to test.
