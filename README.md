# Web Scanner — Automated Linux Tools (Madi's Scanner)

A modular Python reconnaissance and security-scanning tool. **`python/main.py` is the entry point / orchestrator: it imports and calls the scan functions from the module files — scan logic is not re-written inside `main.py`.**

The v3.0 HTML report layout and report files (`companies_scans/<name>_<timestamp>/MadiScanner_Report_<name>.html`, `scan_report_data.json`, plus the text report files written by v3.0) are kept as they are.

## How `python/main.py` calls the modules

| Module file (`python/`) | Function(s) called by `main.py` | Report field |
|---|---|---|
| `general.py` | `create_dir`, `write_file` | Creates report folders / writes report files |
| `domain_name.py` | `get_domain_name(url)` | Domain (`fld`) |
| `ip_address.py` | `get_ip_address(url)` | IP address |
| `run_whois.py` | `extract_domain(url)` | Domain passed to WHOIS |
| `external_whois_helper.py` | `lookup_domain(domain)` (`python-whois`) | WHOIS info |
| `nmapping.py` | `get_nmap(options, target)` (uses `nmap`) | `nmap_result` (`nmap -F`) |
| `robots_txt.py` | `get_robots_txt(url)` | Robots.txt |
| `openport.py` | `check_open_ports(ip, ports)` | Open ports |
| `ssl_checker.py` | `check_ssl_expiry(domain)` | SSL/TLS info |
| `headers_check.py` | `check_security_headers(url)` | Security headers |
| `csp_check.py` | `check_csp(url)` | CSP info |
| `dir_enum.py` | `dir_enum(url)` (uses `wordlists/common.txt`) | Directories |
| `jsscrapping.py` | `extract_js_secrets(url)` (external JS files) | JS secrets |
| `htmlscrap.py` | `extract_html_comments(url)` | HTML comments |
| `banner.py` | `banner_grab(ip, port)` (uses `ncat`) | Service banners |
| `login_detect.py` | `login_page_detected(html)` | Quick login keyword check |
| `login_bruteforce.py` | `run_hatch_login_test(...)` (uses `hatch`) | Brute-force test (only when login form detected) |

Main-only helpers (`CVEDetector`, `EnhancedLoginDetector`, banner-to-service/vulnerability formatting) provide data shapes used by the HTML report sections added in v3.0.

## Setup

Python 3.9+ is recommended (the project modules were originally developed on Python 3.9).

```bash
pip install -r requirements.txt
```

External command-line tools used by modules (install with your package manager):

- **`nmap`** — used by `nmapping.py`
- **`ncat`** (part of the Nmap suite) — used by `banner.py`
- **`hatch`** — used by `login_bruteforce.py` (only called when a login form is detected)

## Usage

Run from the repository root (works from any working directory because `main.py` loads modules from its own folder):

```bash
# Scan one target (label defaults to its domain)
python python/main.py https://example.com

# Custom report label
python python/main.py https://example.com --name MyTarget

# Batch scan multiple URLs
python python/main.py https://one.example https://two.example
```

Or import it programmatically:

```python
import sys
sys.path.insert(0, "python")
import main

main.gather_info_enhanced("Example", "https://example.com")
# Legacy wrappers also work:
main.gather_info("Example", "https://example.com")
main.run_batch_scan([("Example", "https://example.com")])
```

Nmap/brute-force external tools are optional at runtime: if they are not installed, the corresponding modules return an error message and the scan still finishes and writes the HTML report.

## Notes on legacy / reference files

- **`python/main1.py`** and **`pro.txt`** are older AI-generated drafts kept for reference — do not use them as the entry point. Use **`python/main.py`**.
- **`python/run_whois.py` + `python/external_whois_helper.py`**: WHOIS is split this way intentionally. Do **not** create `python/whois.py`, because a file named `whois.py` inside `python/` shadows the `python-whois` package imported by `external_whois_helper.py`.
- **`jsscrapping.py`** was restored to `python/` from its compiled Python 3.9 bytecode (`python/__pycache__/jsscrapping.cpython-39.pyc`) with its original `extract_js_secrets(url)` signature.
- **Duplicate root scripts**: root `dir_enum.py` and `headers_check.py` are older standalone copies. `main.py` imports the `python/` versions explicitly.

## Responsible use

Only scan targets you own or have explicit permission to test. Login brute-forcing and port/vulnerability scans can be intrusive or illegal without authorization.
