#!/usr/bin/env python3
"""
Madi's Scanner - v3.0

Main entry point and orchestrator. Scanning tasks are delegated to the module
files in this directory (general, domain_name, ip_address, run_whois,
external_whois_helper, nmapping, robots_txt, openport, ssl_checker, headers_check,
csp_check, dir_enum, jsscrapping, htmlscrap, banner, login_detect, login_bruteforce).
The HTML report layout and report writer from v3.0 are kept as they are.
"""
import argparse
import json
import logging
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

# Always import project modules from this file's directory (python/),
# regardless of the current working directory or root-level duplicate files.
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
else:
    sys.path.remove(SCRIPT_DIR)
    sys.path.insert(0, SCRIPT_DIR)

PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
_wordlist_candidate = os.path.join(PROJECT_ROOT, 'wordlists')
WORDLIST_DIR = _wordlist_candidate if os.path.isdir(_wordlist_candidate) else os.path.join(os.getcwd(), 'wordlists')

# ==========================================
# 🔥 CALL YOUR ACTUAL MODULES (do not redefine them here)
# ==========================================
from general import create_dir, write_file
from domain_name import get_domain_name
from ip_address import get_ip_address
from run_whois import extract_domain
from external_whois_helper import lookup_domain as get_whois_lookup
from nmapping import get_nmap
from robots_txt import get_robots_txt
from openport import check_open_ports
from ssl_checker import check_ssl_expiry
from headers_check import check_security_headers
from csp_check import check_csp
from dir_enum import dir_enum
from jsscrapping import extract_js_secrets
from htmlscrap import extract_html_comments
from banner import banner_grab
from login_detect import login_page_detected
from login_bruteforce import run_hatch_login_test

try:
    from bs4 import BeautifulSoup
except ImportError:
    print("Warning: BeautifulSoup4 not installed. Install with: pip install beautifulsoup4")
    BeautifulSoup = None  # type: ignore

# ==========================================
# 📝 LOGGING CONFIGURATION
# ==========================================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - [%(filename)s:%(lineno)d] - %(message)s',
    handlers=[
        logging.FileHandler('madis_scanner.log', mode='w', delay=True),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# ==========================================
# ⚙️ CONFIGURATION
# ==========================================
ROOT_DIR = 'companies_scans'
DEFAULT_TIMEOUT = 10
MAX_WORKERS = 5
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 3306, 3389, 5432, 8080, 8443]
CVE_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY")
NVD_REQUEST_DELAY = 0.6 if NVD_API_KEY else 6.1

class CVEDetector:
    """Enhanced CVE detection with NIST NVD API integration."""
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': "Madi's Scanner/3.0 (Educational Purpose)"
        })
        if NVD_API_KEY:
            self.session.headers.update({'apiKey': NVD_API_KEY})
        self.cache = {}

    def search_cve_by_product(self, product: str, version: str) -> List[Dict]:
        cache_key = f"{product}_{version}".lower()
        if cache_key in self.cache:
            logger.debug(f"CVE cache hit for {product} {version}")
            return self.cache[cache_key]

        try:
            product_clean = re.sub(r'[^\w\s.-]', '', product.lower()) # Allow dots and hyphens
            search_term = f"{product_clean} {version}" if version else product_clean
            
            # Using keywordSearch is broad. For more precision, consider cpeName if available.
            # Example: virtualMatchString=cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*
            # For now, keywordSearch is a good starting point.
            params = {
                'keywordSearch': search_term,
                'resultsPerPage': 20, # Max is 2000, but 20-50 is usually enough for specific versions
                # 'sortBy': 'publishedDate', # Not a valid field for NVD API v2.0 for keywordSearch
                # 'sortOrder': 'desc'
            }

            logger.info(f"Querying NVD API for: '{search_term}'")
            time.sleep(NVD_REQUEST_DELAY) # Crucial for respecting NVD rate limits
            response = self.session.get(CVE_API_BASE, params=params, timeout=20)
            
            if response.status_code == 403: # Forbidden, often due to rate limiting
                logger.warning(f"NVD API request forbidden (403) for '{search_term}'. Likely rate-limited. Delay: {NVD_REQUEST_DELAY}s. Content: {response.text[:200]}")
                # Potentially increase delay or stop further NVD calls for this scan
                return []
            response.raise_for_status()
            
            data = response.json()
            cves = []

            for item in data.get('vulnerabilities', []):
                cve_data = item.get('cve', {})
                cve_id = cve_data.get('id', 'N/A')

                metrics = cve_data.get('metrics', {})
                cvss_score = 'N/A'
                severity = 'UNKNOWN'

                # Prefer CVSS v3.1, then v3.0, then v2.0
                if 'cvssMetricV31' in metrics and metrics['cvssMetricV31']:
                    cvss_data = metrics['cvssMetricV31'][0].get('cvssData',{})
                    cvss_score = cvss_data.get('baseScore', 'N/A')
                    severity = cvss_data.get('baseSeverity', 'UNKNOWN')
                elif 'cvssMetricV30' in metrics and metrics['cvssMetricV30']:
                    cvss_data = metrics['cvssMetricV30'][0].get('cvssData',{})
                    cvss_score = cvss_data.get('baseScore', 'N/A')
                    severity = cvss_data.get('baseSeverity', 'UNKNOWN')
                elif 'cvssMetricV2' in metrics and metrics['cvssMetricV2']:
                    cvss_metric_v2 = metrics['cvssMetricV2'][0]
                    cvss_data = cvss_metric_v2.get('cvssData', {})
                    cvss_score = cvss_data.get('baseScore', 'N/A')
                    severity = cvss_metric_v2.get('baseSeverity', 'UNKNOWN') # e.g., "HIGH", "MEDIUM"

                descriptions = cve_data.get('descriptions', [])
                description = 'No English description available.'
                for desc in descriptions:
                    if desc.get('lang') == 'en':
                        description = desc.get('value', 'No description available.')
                        break
                
                if len(description) > 300: # Truncate for report summary
                    description = description[:297] + "..."

                cves.append({
                    'id': cve_id,
                    'score': cvss_score,
                    'severity': severity.upper(),
                    'description': description,
                    'published': cve_data.get('published', 'N/A'),
                    'url': f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id != 'N/A' else '#'
                })

            self.cache[cache_key] = cves
            logger.info(f"Found {len(cves)} CVEs for '{search_term}' via NVD API.")
            return cves

        except requests.exceptions.Timeout:
            logger.error(f"NVD API request timed out for '{search_term}'.")
        except requests.exceptions.RequestException as e:
            logger.error(f"NVD API request failed for '{search_term}': {e}")
        except json.JSONDecodeError as e:
            logger.error(f"Failed to decode NVD API response for '{search_term}'. Response: {response.text[:200] if 'response' in locals() else 'N/A'}")
        except Exception as e:
            logger.error(f"Unexpected error during NVD API search for '{search_term}': {e}", exc_info=True)
        return []

class EnhancedLoginDetector:
    @staticmethod
    def detect_login_forms(html_content: str, current_url: str) -> Dict[str, Any]:
        if not html_content or not BeautifulSoup:
            return {'detected': False, 'forms': [], 'indicators': [], 'login_links': [], 'error': "BeautifulSoup not available or no HTML content."}

        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            login_forms_details = []
            indicators = set() # Use set for unique indicators
            login_links_found = set()

            login_keywords_form = ['login', 'signin', 'auth', 'session', 'credentials', 'access', 'userform', 'member']
            login_keywords_input = ['user', 'email', 'pass', 'pwd', 'credential', 'login', 'membername']
            login_keywords_text_link = ['log in', 'sign in', 'member area', 'customer login', 'authenticate', 'access account']

            forms = soup.find_all('form')
            for form_idx, form in enumerate(forms):
                form_action = urljoin(current_url, form.get('action', ''))
                form_method = form.get('method', 'get').upper()
                form_inputs_details = []
                is_potential_login_form = False
                form_text_lower = str(form).lower()

                # Check form attributes (id, class, name, action)
                for attr_name in ['id', 'class', 'name', 'action']:
                    attr_val = form.get(attr_name)
                    if isinstance(attr_val, list): attr_val = " ".join(attr_val) # class can be a list
                    if attr_val and any(keyword in str(attr_val).lower() for keyword in login_keywords_form):
                        is_potential_login_form = True
                        indicators.add(f"Form {form_idx+1} has login keyword in attribute '{attr_name}'.")
                        break
                
                # Check for password fields
                password_inputs = form.find_all('input', {'type': 'password'})
                if password_inputs:
                    is_potential_login_form = True
                    indicators.add(f"Form {form_idx+1} (Action: {form_action}) contains password input(s).")

                # Analyze inputs
                text_input_present = False
                for inp in form.find_all(['input', 'textarea']): # Selects usually not for user/pass
                    input_type = inp.get('type', 'text').lower()
                    input_name = inp.get('name', '').lower()
                    input_id = inp.get('id', '').lower()
                    input_placeholder = inp.get('placeholder', '').lower()
                    
                    form_inputs_details.append({
                        'type': input_type,
                        'name': inp.get('name', ''), # Keep original case for report
                        'id': inp.get('id', ''),
                        'placeholder': inp.get('placeholder', '')
                    })

                    if input_type in ['text', 'email', 'tel']: # Common types for username/email
                        text_input_present = True
                    
                    if any(keyword in val for keyword in login_keywords_input for val in [input_name, input_id, input_placeholder]):
                        is_potential_login_form = True
                        indicators.add(f"Form {form_idx+1} has input with login keyword (name/id/placeholder).")

                # If it has a password field and some other text field, it's a strong candidate
                if password_inputs and text_input_present:
                    is_potential_login_form = True # Reinforce
                    indicators.add(f"Form {form_idx+1} has password and text/email input fields.")


                # Check surrounding text or button text within the form
                if any(keyword in form_text_lower for keyword in login_keywords_text_link):
                    is_potential_login_form = True
                    indicators.add(f"Form {form_idx+1} contains login-related text (e.g., 'Sign In' button).")


                if is_potential_login_form:
                    login_forms_details.append({
                        'action': form_action,
                        'method': form_method,
                        'inputs': form_inputs_details
                    })
            
            # Look for login-related text content page-wide
            page_text_lower = soup.get_text(" ", strip=True).lower()
            for keyword in login_keywords_text_link:
                if keyword in page_text_lower:
                    indicators.add(f"Page text contains '{keyword}'.")

            # Check for common login page URL patterns in links
            for link_tag in soup.find_all('a', href=True):
                href_val = link_tag.get('href', '')
                link_text_lower = link_tag.get_text(strip=True).lower()
                
                # Check href and link text
                if any(keyword in href_val.lower() for keyword in login_keywords_form) or \
                   any(keyword in link_text_lower for keyword in login_keywords_text_link):
                    full_link = urljoin(current_url, href_val)
                    if len(login_links_found) < 10: # Limit
                        login_links_found.add(full_link)
                        indicators.add(f"Potential login link: '{link_tag.get_text(strip=True)[:30]}...' to {full_link}")

            return {
                'detected': len(login_forms_details) > 0, # Base detection on actual forms found
                'forms': login_forms_details,
                'indicators': sorted(list(indicators))[:15], # Limit indicators
                'login_links': sorted(list(login_links_found))
            }

        except Exception as e:
            logger.error(f"Login detection error on {current_url}: {e}", exc_info=True)
            return {'detected': False, 'forms': [], 'indicators': [], 'login_links': [], 'error': str(e)}

def load_vulnerability_signatures() -> List[Tuple[str, str, str]]:
    """Load (product, version_pattern, note) signatures from vuln_banners.txt.

    Supports the formats used in vuln_banners.txt:
      product version, product/version, product_version, Jetty <x.y
      product version - CVE-...
      product version | CVE-... | description
      product|version|note
    """
    signatures: List[Tuple[str, str, str]] = []
    try:
        vuln_path = os.path.join(SCRIPT_DIR, 'vuln_banners.txt')
        if not os.path.exists(vuln_path):
            logger.warning(f"Vulnerability signatures file not found: {vuln_path}")
            return signatures

        with open(vuln_path, 'r', encoding='utf-8') as f:
            for line_num, raw_line in enumerate(f, 1):
                line = raw_line.strip()
                if not line or line.startswith('#'):
                    continue
                try:
                    if '|' in line:
                        parts = [p.strip() for p in line.split('|')]
                        if parts and parts[0] and re.search(r'\d', parts[0]):
                            head = parts[0]
                            note = ' | '.join(p for p in parts[1:] if p) or 'Known vulnerability'
                        elif len(parts) >= 3:
                            head = f"{parts[0]} {parts[1]}".strip()
                            note = parts[2] or 'Known vulnerability'
                        else:
                            head = parts[0]
                            note = parts[1] if len(parts) > 1 else 'Known vulnerability'
                    elif ' - ' in line:
                        head, note = (p.strip() for p in line.split(' - ', 1))
                    else:
                        head, note = line, 'Known vulnerability'

                    # Turn OpenSSH_5.3 / nginx/1.10.1 into words, keeping '5.1 / 5.5' intact.
                    head_norm = re.sub(r'(?<=[A-Za-z])/(?=\d)', ' ', head).replace('_', ' ')
                    tokens = head_norm.split()
                    if not tokens:
                        continue

                    first_two = ' '.join(tokens[:2]).lower()
                    if first_two == 'apache httpd' and len(tokens) > 2:
                        product, rest_tokens = 'apache', tokens[2:]
                    elif first_two == 'microsoft iis' and len(tokens) > 2:
                        product, rest_tokens = 'microsoft-iis', tokens[2:]
                    else:
                        product, rest_tokens = tokens[0].lower(), tokens[1:]

                    version_text = ' '.join(rest_tokens) if rest_tokens else 'any'
                    for v_part in version_text.split('/'):
                        v = v_part.strip()
                        if not v:
                            continue
                        if v.startswith('<'):
                            vpattern = 'below ' + v[1:].strip()
                        else:
                            vpattern = re.sub(r'(?:\.x)+$', '', v, flags=re.I) or 'any'
                        signatures.append((product, vpattern.lower(), note or 'Known vulnerability'))
                except Exception as e:
                    logger.warning(f"Skipping malformed signature line {line_num}: {line} - {e}")

        logger.info(f"Loaded {len(signatures)} vulnerability signatures from {vuln_path}")
    except Exception as e:
        logger.error(f"Failed to load vulnerability signatures: {e}", exc_info=True)
    return signatures

def banner_grab_improved(ip: str, port: int) -> Dict[str, Any]:
    """Wrap banner.py's banner_grab() and attach service metadata for the HTML report."""
    try:
        banner_text = banner_grab(ip, port)
        if banner_text is None:
            banner_text = "No banner returned"
        banner_text = str(banner_text)

        if "Error" in banner_text:
            status = 'error'
        elif "No banner returned" in banner_text:
            status = 'no_banner'
        elif "timed out" in banner_text.lower() or "timeout" in banner_text.lower():
            status = 'timeout'
        else:
            status = 'success'

        service_info = detect_service_from_banner(banner_text, port)
        return {
            'port': port,
            'banner': banner_text,
            'service': service_info,
            'status': status,
        }
    except Exception as e:
        logger.error(f"Error grabbing banner from {ip}:{port} - {e}")
        return {
            'port': port,
            'banner': f"Error grabbing banner: {e}",
            'service': {},
            'status': 'error',
        }

def detect_service_from_banner(banner: str, port: int) -> Dict[str, str]:
    service_info = {'name': 'Unknown', 'version': '', 'product': ''}
    banner_lower = banner.lower()

    # More comprehensive patterns (product_name, regex_for_version, service_name_override)
    # Order from more specific to more general
    service_patterns = [
        ('Apache Tomcat', r'apache tomcat(?:/\s*([\d\.]+))?', 'HTTP'),
        ('Apache Coyote', r'apache coyote(?:/\s*([\d\.]+))?', 'HTTP'),
        ('Jetty', r'jetty(?:/\s*([\d\.v-]+))?', 'HTTP'),
        ('nginx', r'nginx(?:/\s*([\w\d\.-]+))?', 'HTTP'),
        ('IIS', r'microsoft-iis(?:/\s*([\d\.]+))', 'HTTP'),
        ('Apache', r'apache(?:/\s*([\d\.]+))?(?:\s+\(([^)]+)\))?', 'HTTP'), # Captures OS in group 2
        ('lighttpd', r'lighttpd(?:/\s*([\d\.]+))?', 'HTTP'),
        ('OpenSSH', r'openssh[_-](\w+[\d\.\w+-]+(?:p\d+)?)', 'SSH'), # Handles versions like 8.2p1
        ('Dropbear sshd', r'dropbear sshd(?: v?([\d\.]+))?', 'SSH'),
        ('SSH', r'ssh-\d\.\d+-([^\s]+)', 'SSH'), # Generic SSH
        ('vsftpd', r'vsftpd\s+(?:version\s+)?([\d\.]+)', 'FTP'),
        ('ProFTPD', r'proftpd\s+([\d\.]+)', 'FTP'),
        ('Pure-FTPd', r'pure-ftpd\s*(?:\((?:.*version\s*([\d\.]+)|.*)\))?', 'FTP'),
        ('FileZilla Server', r'filezilla server(?: version\s*([\d\.]+))?', 'FTP'),
        ('MySQL', r'(?:mariadb|mysql)\s*(?:version\s*\'?([\d\.\w-]+))?', 'MySQL/MariaDB'), # Catches MariaDB too
        ('PostgreSQL', r'postgresql\s+([\d\.]+)', 'PostgreSQL'),
        ('MongoDB', r'mongodb server v?([\d\.]+)', 'MongoDB'),
        ('Redis', r'redis_version:([\d\.]+)', 'Redis'),
        ('Postfix', r'postfix', 'SMTP'),
        ('Exim', r'exim\s*(?:([\d\.]+))?', 'SMTP'),
        ('Sendmail', r'sendmail', 'SMTP'),
        ('Microsoft Exchange', r'microsoft exchange', 'SMTP/Exchange'),
        ('Dovecot', r'dovecot', 'IMAP/POP3'),
        ('ISC BIND', r'bind\s+([\d\.\-P]+)', 'DNS'),
        ('dnsmasq', r'dnsmasq-([\d\.]+)', 'DNS'),
    ]

    for product, pattern, service_name_override in service_patterns:
        match = re.search(pattern, banner, re.I)
        if match:
            service_info['product'] = product
            service_info['version'] = match.group(1).strip() if len(match.groups()) > 0 and match.group(1) else ''
            service_info['name'] = service_name_override if service_name_override else product
            
            if service_info['version']: # Clean up version
                service_info['version'] = re.sub(r'^[vV=]', '', service_info['version']) # Remove leading v, V, =
                service_info['version'] = re.split(r'[\s(-]', service_info['version'])[0] # Take part before space, (, -

            if product == 'Apache' and len(match.groups()) > 1 and match.group(2):
                service_info['os_hint'] = match.group(2).strip()
            return service_info

    # Fallback to port-based detection
    port_services = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP',
        110: 'POP3', 139: 'NetBIOS-SSN', 143: 'IMAP', 443: 'HTTPS', 445: 'Microsoft-DS (SMB)',
        993: 'IMAPS', 995: 'POP3S', 3306: 'MySQL', 3389: 'RDP (MS-WBT-Server)',
        5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt',
        27017: 'MongoDB'
    }
    service_info['name'] = port_services.get(port, 'Unknown')
    if banner and service_info['product'] == '': # If banner exists but no product parsed
        first_line = banner.splitlines()[0] if banner.splitlines() else banner
        service_info['product'] = first_line[:60].strip() # Store first line as generic product

    return service_info

def analyze_vulnerabilities_enhanced(banner_data: List[Dict], vuln_signatures: List[Tuple[str, str, str]]) -> List[Dict]:
    vulnerabilities = []
    cve_detector = CVEDetector()
    processed_services_for_nvd = set()

    for banner_info in banner_data:
        if banner_info['status'] != 'success' or not banner_info['banner'] or banner_info['banner'] == "No banner returned":
            continue

        banner_text = banner_info['banner']
        service_details = banner_info['service']
        port = banner_info['port']
        banner_lower = banner_text.lower()

        # 1. Local Signatures
        for sig_product, sig_version_pattern, sig_cve_note in vuln_signatures:
            if sig_product in banner_lower: # Product keyword match
                version_match_local = False
                detected_version = service_details.get('version', '').lower()

                if not sig_version_pattern or sig_version_pattern == "any":
                    version_match_local = True
                elif sig_version_pattern.startswith("below "):
                    try:
                        ver_limit_str = sig_version_pattern.replace("below ", "").strip()
                        # Naive version comparison, works for simple X.Y.Z
                        # A proper library like 'packaging.version' would be better for complex cases
                        if detected_version and detected_version < ver_limit_str:
                             version_match_local = True
                    except: pass # Ignore comparison errors
                elif detected_version and detected_version.startswith(sig_version_pattern):
                    version_match_local = True
                elif sig_version_pattern in banner_lower: # Fallback: check if pattern is in banner
                     version_match_local = True


                if version_match_local:
                    vuln = {
                        'port': port,
                        'product': service_details.get('product', sig_product.title()),
                        'version': detected_version if detected_version else sig_version_pattern,
                        'cve_id': 'N/A (Local Signature)', 'cve_local_note': sig_cve_note,
                        'description': sig_cve_note, 'banner': banner_text.strip(),
                        'severity': 'INFO', 'source': 'Local Signatures', 'url': '#'
                    }
                    cve_match_in_note = re.search(r'(CVE-\d{4}-\d{4,7})', sig_cve_note, re.I)
                    if cve_match_in_note:
                        vuln['cve_id'] = cve_match_in_note.group(1).upper()
                        vuln['url'] = f"https://nvd.nist.gov/vuln/detail/{vuln['cve_id']}"
                    
                    # Severity hint from local note
                    note_lower = sig_cve_note.lower()
                    if any(k in note_lower for k in ['rce', 'critical', 'execution', 'backdoor', 'auth bypass']): vuln['severity'] = 'CRITICAL'
                    elif any(k in note_lower for k in ['high', 'traversal', 'injection', 'privilege escalation']): vuln['severity'] = 'HIGH'
                    elif any(k in note_lower for k in ['medium', 'overflow', 'xss', 'dos', 'info leak']): vuln['severity'] = 'MEDIUM'
                    elif any(k in note_lower for k in ['low', 'enumeration']): vuln['severity'] = 'LOW'
                    
                    vulnerabilities.append(vuln)
                    logger.debug(f"Local sig match: Port {port}, {sig_product} {sig_version_pattern} -> {sig_cve_note}")

        # 2. NVD API Lookup
        nvd_product_name = service_details.get('product')
        nvd_product_version = service_details.get('version')

        if nvd_product_name and nvd_product_version: # Must have both
            # Create a simplified version for broader NVD search (e.g., 2.4 from 2.4.51-ubuntu0.1)
            major_minor_version = '.'.join(nvd_product_version.split('.')[:2])
            
            service_key_specific = (nvd_product_name, nvd_product_version)
            service_key_broad = (nvd_product_name, major_minor_version)

            # Query NVD for specific version first, then broad if no results or if different
            versions_to_query = [(nvd_product_name, nvd_product_version)]
            if major_minor_version != nvd_product_version and service_key_broad not in processed_services_for_nvd:
                versions_to_query.append((nvd_product_name, major_minor_version))

            for p_name, p_ver in versions_to_query:
                current_service_key = (p_name, p_ver)
                if current_service_key not in processed_services_for_nvd:
                    api_cves = cve_detector.search_cve_by_product(p_name, p_ver)
                    processed_services_for_nvd.add(current_service_key)
                    
                    for cve in api_cves[:3]: # Limit to top 3 relevant CVEs per product/version query
                        vuln = {
                            'port': port, 'product': nvd_product_name, # Report original detected product
                            'version': nvd_product_version, # Report original detected version
                            'cve_id': cve['id'], 'cve_score': cve['score'], 'severity': cve['severity'],
                            'description': cve['description'], 'published': cve.get('published', 'N/A'),
                            'banner': banner_text.strip(), 'source': f'NIST NVD API (query: {p_name} {p_ver})', 'url': cve['url']
                        }
                        vulnerabilities.append(vuln)
    
    # Deduplicate and Sort
    unique_vulnerabilities = []
    seen_vulns_keys = set()
    for v in vulnerabilities:
        key = (v['cve_id'], v['port']) if v['cve_id'] and 'N/A' not in v['cve_id'] else (v['description'][:50], v['port'])
        if key not in seen_vulns_keys:
            unique_vulnerabilities.append(v)
            seen_vulns_keys.add(key)
    
    severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4, 'UNKNOWN': 5}
    unique_vulnerabilities.sort(key=lambda x: severity_order.get(x.get('severity', 'UNKNOWN').upper(), 99))
    
    logger.info(f"Vulnerability analysis found {len(unique_vulnerabilities)} unique potential issues.")
    return unique_vulnerabilities

def generate_html_report(scan_data: Dict) -> str:
    """Generate beautiful HTML report template."""
    # This function now just returns the template string.
    # The actual data formatting is done in generate_complete_html_report.

    html_template = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Madi's Scanner Report - {name}</title>
    <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@300;400;500;700&family=Open+Sans:wght@300;400;600&display=swap" rel="stylesheet">
    <style>
        :root {{
            --primary-color: #00796b; /* Teal */
            --primary-dark: #004d40;
            --secondary-color: #4CAF50; /* Green */
            --accent-color: #ff9800; /* Orange */
            --light-gray: #f4f7f9;
            --medium-gray: #e0e0e0;
            --dark-gray: #333333;
            --text-color: #2c3e50;
            --card-bg: #ffffff;
            --border-radius: 8px;
            --shadow: 0 4px 12px rgba(0, 0, 0, 0.08);
            --font-main: 'Roboto', 'Open Sans', system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Oxygen, Ubuntu, Cantarell, "Helvetica Neue", sans-serif;
        }}
        
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: var(--font-main);
            line-height: 1.6;
            color: var(--text-color);
            background-color: var(--light-gray);
            padding: 20px;
        }}
        
        .container {{
            max-width: 1300px; /* Increased max-width */
            margin: 20px auto;
            background: var(--card-bg);
            border-radius: var(--border-radius);
            box-shadow: 0 10px 30px rgba(0,0,0,0.1);
            overflow: hidden;
        }}
        
        .header {{
            background: linear-gradient(135deg, var(--primary-dark) 0%, var(--primary-color) 100%);
            color: white;
            padding: 40px 30px;
            text-align: center;
            position: relative;
        }}
        
        .header::before {{ /* Subtle pattern */
            content: '';
            position: absolute;
            top: 0; left: 0; right: 0; bottom: 0;
            background-image: radial-gradient(rgba(255,255,255,0.05) 1px, transparent 1px);
            background-size: 10px 10px;
            opacity: 0.5;
        }}

        .header h1 {{
            font-size: 2.8em;
            font-weight: 700;
            margin-bottom: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 15px;
            animation: fadeInDown 0.8s ease-out;
        }}

        .header .subtitle {{
            font-size: 1.2em;
            opacity: 0.9;
            font-weight: 300;
        }}
        
        .nav-tabs {{
            display: flex;
            background: #f8f9fa; /* Lighter than body for contrast */
            border-bottom: 1px solid var(--medium-gray);
        }}
        
        .nav-tab {{
            flex: 1;
            padding: 18px 20px;
            background: none;
            border: none;
            cursor: pointer;
            font-size: 1.05em; /* Slightly larger */
            font-weight: 500;
            color: var(--text-color);
            transition: all 0.25s ease-in-out;
            border-bottom: 3px solid transparent;
            text-align: center;
        }}
        
        .nav-tab:hover {{
            background: #e9ecef;
            color: var(--primary-color);
        }}
        
        .nav-tab.active {{
            background: var(--card-bg);
            border-bottom-color: var(--primary-color);
            color: var(--primary-color);
            font-weight: 700;
        }}
        
        .content {{
            padding: 30px; /* Consistent padding */
        }}
        
        .tab-content {{ display: none; }}
        .tab-content.active {{
            display: block;
            animation: fadeInUp 0.6s ease-out;
        }}
        
        @keyframes fadeInDown {{ from {{ opacity: 0; transform: translateY(-20px); }} to {{ opacity: 1; transform: translateY(0); }} }}
        @keyframes fadeInUp {{ from {{ opacity: 0; transform: translateY(20px); }} to {{ opacity: 1; transform: translateY(0); }} }}
        
        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); /* Responsive grid */
            gap: 25px;
            margin-bottom: 30px;
        }}
        
        .info-card, .metric, .login-form-card {{
            background: var(--card-bg);
            padding: 25px;
            border-radius: var(--border-radius);
            border: 1px solid var(--medium-gray);
            box-shadow: var(--shadow);
            transition: transform 0.2s ease-in-out, box-shadow 0.2s ease-in-out;
        }}
        
        .info-card:hover, .metric:hover, .login-form-card:hover {{
            transform: translateY(-5px);
            box-shadow: 0 8px 20px rgba(0,0,0,0.12);
        }}
        
        .info-card h3, .login-form-card h3 {{
            color: var(--primary-color);
            margin-bottom: 15px;
            font-size: 1.4em;
            font-weight: 500;
            border-bottom: 2px solid var(--primary-color);
            padding-bottom: 10px;
        }}
        .info-card p, .info-card li {{ margin-bottom: 8px; }}
        .info-card ul {{ list-style-position: inside; padding-left: 0; }}

        .metric {{
            text-align: center;
        }}
        .metric-value {{
            font-size: 3em;
            font-weight: 700;
            color: var(--primary-color);
            margin-bottom: 5px;
        }}
        .metric-label {{
            font-size: 1em;
            color: #555;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}

        .vulnerability-card {{
            background: var(--card-bg);
            border: 1px solid var(--medium-gray);
            border-left-width: 5px; /* Severity indicator */
            margin-bottom: 20px;
            padding: 20px;
            border-radius: var(--border-radius);
            box-shadow: var(--shadow);
            transition: transform 0.2s ease, box-shadow 0.2s ease;
        }}
        .vulnerability-card:hover {{
            transform: translateY(-3px);
            box-shadow: 0 6px 15px rgba(0,0,0,0.12);
        }}

        /* Severity specific styling for vulnerability cards */
        .vulnerability-card.severity-critical {{ border-left-color: #c0392b; background-color: #fdedec; }}
        .vulnerability-card.severity-high    {{ border-left-color: #e67e22; background-color: #fff8e1; }}
        .vulnerability-card.severity-medium  {{ border-left-color: #f1c40f; background-color: #fffbeb; }}
        .vulnerability-card.severity-low     {{ border-left-color: #2ecc71; background-color: #e8f5e9; }}
        .vulnerability-card.severity-info    {{ border-left-color: #3498db; background-color: #eaf4fb; }}
        .vulnerability-card.severity-unknown {{ border-left-color: #95a5a6; background-color: #f0f1f1; }}

        .vulnerability-card strong {{ color: var(--dark-gray); }}
        .vulnerability-card .vuln-header {{ display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 12px; flex-wrap: wrap; }}
        .vulnerability-card .vuln-title-group {{ flex-grow: 1; }}
        .vulnerability-card .vuln-meta {{ text-align: right; font-size: 0.9em; color: #555; white-space: nowrap; }}
        .vulnerability-card .vuln-meta div {{ margin-bottom: 3px; }}
        .vulnerability-card p {{ margin-bottom: 10px; font-size: 0.95em; }}
        .vulnerability-card details summary {{ cursor: pointer; font-weight: 600; color: var(--primary-color); margin-top:10px; }}
        
        .cve-badge {{
            display: inline-block;
            background: #555;
            color: white;
            padding: 5px 12px;
            border-radius: 15px;
            font-size: 0.85em;
            font-weight: 600;
            margin-right: 10px;
            text-decoration: none;
        }}
        .cve-badge:hover {{ background: #333; }}
        
        .severity-badge {{
            display: inline-block;
            padding: 5px 12px;
            border-radius: 15px;
            font-size: 0.85em;
            font-weight: 600;
            text-transform: uppercase;
        }}
        .severity-badge.severity-critical {{ background-color: #c0392b; color: white; }}
        .severity-badge.severity-high    {{ background-color: #e67e22; color: white; }}
        .severity-badge.severity-medium  {{ background-color: #f1c40f; color: var(--dark-gray); }}
        .severity-badge.severity-low     {{ background-color: #2ecc71; color: white; }}
        .severity-badge.severity-info    {{ background-color: #3498db; color: white; }}
        .severity-badge.severity-unknown {{ background-color: #95a5a6; color: white; }}
        
        .port-list {{ display: flex; flex-wrap: wrap; gap: 10px; margin-top: 10px; }}
        .port-badge {{
            background: var(--primary-color);
            color: white;
            padding: 6px 14px;
            border-radius: 15px;
            font-size: 0.9em;
            font-weight: 500;
        }}
        
        .login-form-details {{ /* Specific styling for individual forms if needed */
            background: #eef7ff; /* Light blue tint */
            border: 1px solid #cce4ff;
            padding: 15px;
            border-radius: var(--border-radius);
            margin-bottom: 15px;
        }}
        .login-form-details h4 {{ color: var(--primary-dark); margin-bottom: 8px; }}
        
        .footer {{
            background: var(--primary-dark);
            color: rgba(255,255,255,0.8);
            padding: 25px;
            text-align: center;
            font-size: 0.9em;
        }}
        
        .status-badge {{
            display: inline-block;
            padding: 4px 10px;
            border-radius: 12px;
            font-size: 0.8em;
            font-weight: 600;
            text-transform: capitalize;
        }}
        .status-success {{ background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }}
        .status-warning, .status-no_banner, .status-timeout, .status-connection_error {{ background: #fff3cd; color: #856404; border: 1px solid #ffeeba; }}
        .status-error, .status-error_ncat_missing {{ background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }}
        
        pre {{
            background: #2c3e50; /* Dark background for code */
            color: #ecf0f1; /* Light text */
            padding: 20px;
            border-radius: var(--border-radius);
            overflow-x: auto;
            font-size: 0.9em;
            border: 1px solid #34495e;
            box-shadow: inset 0 2px 5px rgba(0,0,0,0.2);
            white-space: pre-wrap; /* Allow wrapping */
            word-break: break-all; /* Break long words */
        }}
        
        h2 {{ /* Section titles */
            font-size: 1.8em;
            color: var(--primary-dark);
            margin-bottom: 25px;
            padding-bottom: 10px;
            border-bottom: 3px solid var(--primary-color);
            font-weight: 500;
        }}
        details > summary {{ font-weight: bold; cursor: pointer; margin-bottom: 5px; color: var(--primary-color); }}
        details > summary:hover {{ color: var(--primary-dark); }}
        details pre {{ margin-top: 10px; }}
        ul {{ padding-left: 20px; }}
        li {{ margin-bottom: 5px; }}

    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>
                <svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                    <path d="m9 12 2 2 4-4"></path>
                </svg>
                Madi's Scanner Report
            </h1>
            <div class="subtitle">Target: {target_url} | Scanned: {timestamp}</div>
        </div>
        
        <div class="nav-tabs">
            <button class="nav-tab active" onclick="showTab(event, 'overview')">Overview</button>
            <button class="nav-tab" onclick="showTab(event, 'vulnerabilities')">Vulnerabilities ({vulnerability_count})</button>
            <button class="nav-tab" onclick="showTab(event, 'services')">Services & Ports</button>
            <button class="nav-tab" onclick="showTab(event, 'login')">Login Analysis</button>
            <button class="nav-tab" onclick="showTab(event, 'technical')">Technical Details</button>
        </div>
        
        <div class="content">
            <div id="overview" class="tab-content active">
                <h2>Scan Overview</h2>
                <div class="info-grid">
                    <div class="metric">
                        <div class="metric-value">{open_ports_count}</div>
                        <div class="metric-label">Open Ports</div>
                    </div>
                    <div class="metric">
                        <div class="metric-value">{vulnerability_count}</div>
                        <div class="metric-label">Vulnerabilities</div>
                    </div>
                     <div class="metric">
                        <div class="metric-value">{critical_vulns_count}</div>
                        <div class="metric-label">Critical Vulns</div>
                    </div>
                    <div class="metric">
                        <div class="metric-value">{high_vulns_count}</div>
                        <div class="metric-label">High Vulns</div>
                    </div>
                    <div class="metric">
                        <div class="metric-value">{scan_duration}s</div>
                        <div class="metric-label">Scan Time</div>
                    </div>
                    <div class="metric">
                        <div class="metric-value">{login_detected_metric}</div>
                        <div class="metric-label">Login Pages</div>
                    </div>
                </div>
                
                <div class="info-grid">
                    <div class="info-card">
                        <h3>🎯 Target Information</h3>
                        <p><strong>URL:</strong> <a href="{target_url}" target="_blank" rel="noopener noreferrer">{target_url}</a></p>
                        <p><strong>Domain:</strong> {domain}</p>
                        <p><strong>IP Address:</strong> {ip_address}</p>
                        <p><strong>Scan Date:</strong> {timestamp}</p>
                    </div>
                    
                    <div class="info-card">
                        <h3>🔌 Open Ports</h3>
                        <div class="port-list">
                            {open_ports_html}
                        </div>
                    </div>
                </div>
                 <div class="info-card">
                    <h3>📝 Scan Summary</h3>
                    <p>{scan_summary_text}</p>
                </div>
            </div>
            
            <div id="vulnerabilities" class="tab-content">
                <h2>🚨 Vulnerability Assessment</h2>
                {vulnerabilities_html}
            </div>
            
            <div id="services" class="tab-content">
                <h2>🔧 Services & Banner Information</h2>
                <div class="info-grid">
                    {services_html}
                </div>
            </div>
            
            <div id="login" class="tab-content">
                <h2>🔐 Login Page Analysis</h2>
                {login_analysis_html}
            </div>
            
            <div id="technical" class="tab-content">
                <h2>📋 Technical Details</h2>
                {technical_details_html}
            </div>
        </div>
        
        <div class="footer">
            <p>Generated by Madi's Scanner v3.0 | Scan Duration: {scan_duration}s</p>
        </div>
    </div>
    
    <script>
        function showTab(event, tabName) {{
            const contents = document.querySelectorAll('.tab-content');
            contents.forEach(content => content.classList.remove('active'));
            
            const tabs = document.querySelectorAll('.nav-tab');
            tabs.forEach(tab => tab.classList.remove('active'));
            
            document.getElementById(tabName).classList.add('active');
            event.currentTarget.classList.add('active');
        }}
    </script>
</body>
</html>
    """
    return html_template

def generate_complete_html_report(scan_data: Dict) -> str:
    """Generate the complete HTML report with all data."""

    open_ports_html = "".join([f'<span class="port-badge">{port}</span>' for port in scan_data.get('open_ports', [])])
    if not open_ports_html:
        open_ports_html = '<span class="status-badge status-warning">No open ports detected or scan skipped</span>'

    vulnerabilities_html = ""
    if scan_data.get('vulnerabilities'):
        for vuln in scan_data['vulnerabilities']:
            severity = vuln.get('severity', 'UNKNOWN').upper()
            severity_map = {'CRITICAL': 'critical', 'HIGH': 'high', 'MEDIUM': 'medium', 'LOW': 'low', 'INFO': 'info'}
            vuln_card_class = f"severity-{severity_map.get(severity, 'unknown')}"
            
            cve_id = vuln.get('cve_id', 'N/A')
            cve_url = vuln.get('url', '#')
            if cve_id == 'N/A (Local Signature)' and "CVE-" in vuln.get('cve_local_note', ''):
                 cve_match = re.search(r'(CVE-\d{4}-\d{4,7})', vuln['cve_local_note'], re.I)
                 if cve_match: 
                     cve_id = cve_match.group(1).upper()
                     cve_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"


            vulnerabilities_html += f'''
            <div class="vulnerability-card {vuln_card_class}">
                <div class="vuln-header">
                    <div class="vuln-title-group">
                        <a href="{cve_url}" target="_blank" rel="noopener noreferrer" class="cve-badge">{cve_id}</a>
                        <strong>{vuln.get('product', 'Unknown Product')} {vuln.get('version', '')}</strong>
                    </div>
                    <div class="vuln-meta">
                        <div><span class="severity-badge {vuln_card_class}">{severity}</span></div>
                        <div><strong>Port:</strong> {vuln.get('port', 'N/A')}</div>
                        {f"<div><strong>CVSS:</strong> {vuln.get('cve_score', 'N/A')}</div>" if vuln.get('cve_score', 'N/A') != 'N/A' else ""}
                    </div>
                </div>
                <p><strong>Description:</strong> {vuln.get('description', 'No description available.')}</p>
                <p><small>Source: {vuln.get('source', 'N/A')} | Published: {vuln.get('published', 'N/A')}</small></p>
                {f"<p><small>Local Note: {vuln.get('cve_local_note')}</small></p>" if vuln.get('cve_local_note') else ""}
                <details>
                    <summary>Banner Information</summary>
                    <pre>{vuln.get('banner', 'N/A') if vuln.get('banner') else 'No banner associated or applicable.'}</pre>
                </details>
            </div>
            '''
    else:
        vulnerabilities_html = '<div class="info-card"><p>✅ No vulnerabilities identified based on current checks.</p></div>'

    services_html = ""
    if scan_data.get('banner_data'):
        for banner_info in scan_data['banner_data']:
            status = banner_info.get('status', 'unknown')
            status_class = f"status-{status.lower().replace('_', '-')}"
            
            service = banner_info.get('service', {})
            service_name = service.get('name', 'Unknown')
            service_product = service.get('product', '')
            service_version = service.get('version', '')

            services_html += f'''
            <div class="info-card">
                <h3><svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="margin-right: 8px; vertical-align: text-bottom;"><path d="M20 11.08V8l-6-4H4l6 4v3.08"></path><path d="M17 13.4V20l-5-3-5 3v-6.6"></path></svg>Port {banner_info.get('port', 'N/A')}</h3>
                <p><strong>Status:</strong> <span class="status-badge {status_class}">{status.replace('_', ' ')}</span></p>
                <p><strong>Service:</strong> {service_name.title()}</p>
                {f"<p><strong>Product:</strong> {service_product} {service_version}</p>" if service_product else ""}
                <details>
                    <summary>Full Banner</summary>
                    <pre>{banner_info.get('banner', 'N/A')}</pre>
                </details>
            </div>
            '''
    else:
        services_html = '<div class="info-card"><p>ℹ️ No service banner information collected or ports were closed.</p></div>'

    login_analysis = scan_data.get('login_analysis', {})
    login_analysis_html = '<div class="login-form-card">'
    if login_analysis.get('detected'):
        login_analysis_html += '<h3><svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="margin-right: 8px; vertical-align: text-bottom;"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>Login Page Detected</h3>'
        if login_analysis.get('forms'):
            login_analysis_html += f'<p><strong>Forms Found:</strong> {len(login_analysis["forms"])}</p>'
            for i, form in enumerate(login_analysis['forms'][:3], 1):
                login_analysis_html += f'''
                <div class="login-form-details">
                    <h4>Form {i} Details</h4>
                    <p><strong>Action:</strong> {form.get('action', 'N/A')}</p>
                    <p><strong>Method:</strong> {form.get('method', 'GET')}</p>
                    <p><strong>Inputs ({len(form.get('inputs', []))}):</strong></p>
                    <ul>{''.join([f"<li>Type: {inp.get('type')}, Name: {inp.get('name', 'N/A')}, ID: {inp.get('id', 'N/A')}" for inp in form.get('inputs', [])[:5]])}</ul>
                    {f"... and {len(form.get('inputs', [])) - 5} more inputs" if len(form.get('inputs', [])) > 5 else ""}
                </div>
                '''
            if len(login_analysis['forms']) > 3:
                 login_analysis_html += f"<p><em>... and {len(login_analysis['forms']) - 3} more forms (check JSON report for full list).</em></p>"

        if login_analysis.get('login_links'):
            login_analysis_html += '<h4>Potential Login Links:</h4><ul>'
            for link in login_analysis['login_links'][:5]:
                login_analysis_html += f'<li><a href="{link}" target="_blank" rel="noopener noreferrer">{link}</a></li>'
            login_analysis_html += '</ul>'
        
        if login_analysis.get('indicators'):
            login_analysis_html += '<h4>Detection Indicators:</h4><ul>'
            for indicator in login_analysis['indicators'][:5]:
                login_analysis_html += f'<li>{indicator}</li>'
            login_analysis_html += '</ul>'
        
        if login_analysis.get('error'):
            login_analysis_html += f'<p><strong>Error during detection:</strong> <span class="status-badge status-error">{login_analysis["error"]}</span></p>'

    else:
        login_analysis_html += '<h3><svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="margin-right: 8px; vertical-align: text-bottom;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>No Login Pages Detected</h3><p>Automated checks did not find clear login forms or strong indicators.</p>'
        if login_analysis.get('error'):
            login_analysis_html += f'<p><strong>Note:</strong> There was an error during detection: <span class="status-badge status-error">{login_analysis["error"]}</span>. This might affect results.</p>'
    login_analysis_html += '</div>'

    if scan_data.get('brute_force_result') and scan_data['brute_force_result'] != 'N/A' and "Skipping" not in scan_data['brute_force_result']:
        login_analysis_html += f'''
        <div class="info-card" style="margin-top: 20px;">
            <h3><svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="margin-right: 8px; vertical-align: text-bottom;"><polyline points="9 11 12 14 22 4"></polyline><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path></svg>Login Brute-Force Test</h3>
            <pre>{scan_data['brute_force_result']}</pre>
        </div>
        '''
    elif "Skipping" in str(scan_data.get('brute_force_result','')):
         login_analysis_html += f'''
        <div class="info-card" style="margin-top: 20px;">
            <h3>Login Brute-Force Test</h3>
            <p>{scan_data['brute_force_result']}</p>
        </div>
        '''

    def format_tech_detail(data, default_msg="N/A or not found."):
        # Sanitize HTML for display
        def sanitize_html(text_data):
            if not isinstance(text_data, str): text_data = str(text_data)
            return text_data.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

        if isinstance(data, list):
            if not data: return f"<p>{default_msg}</p>"
            items_html = "".join([f'<li>{sanitize_html(item)}</li>' for item in data[:10]]) # Show first 10
            more_items_html = f"<p><em>... and {len(data)-10} more items (check text/JSON report).</em></p>" if len(data) > 10 else ""
            return f"<ul>{items_html}</ul>{more_items_html}"
        
        data_str = str(data)
        if data_str.strip() and data_str != "N/A" and "Error:" not in data_str and "Timeout" not in data_str and "No results" not in data_str and "not found" not in data_str.lower() and "not available" not in data_str.lower() and "skipped" not in data_str.lower():
            return f"<pre>{sanitize_html(data_str)}</pre>"
        
        return f"<p>{sanitize_html(data_str) if (data_str.strip()) else default_msg}</p>"


    technical_details_html = f'''
    <div class="info-grid">
        <div class="info-card">
            <h3>Nmap Scan</h3>
            {format_tech_detail(scan_data.get('nmap_result'), "Nmap scan skipped, failed, or no results.")}
        </div>
        <div class="info-card">
            <h3>Robots.txt</h3>
            {format_tech_detail(scan_data.get('robots_content'), "robots.txt not found or inaccessible.")}
        </div>
        <div class="info-card">
            <h3>Security Headers</h3>
            {format_tech_detail(scan_data.get('security_headers'), "Could not fetch/analyze security headers.")}
        </div>
        <div class="info-card">
            <h3>SSL/TLS Information</h3>
            {format_tech_detail(scan_data.get('ssl_info'), "SSL/TLS info not available or not applicable (e.g., HTTP site).")}
        </div>
        <div class="info-card">
            <h3>Content Security Policy (CSP)</h3>
            {format_tech_detail(scan_data.get('csp_info'), "CSP not found or not configured.")}
        </div>
        <div class="info-card">
            <h3>Discovered Directories</h3>
            {format_tech_detail(scan_data.get('directories', []), "No directories discovered or enumeration skipped/failed.")}
        </div>
        <div class="info-card">
            <h3>JavaScript Secrets/Endpoints</h3>
            {format_tech_detail(scan_data.get('js_secrets', []), "No sensitive info found in JS or scan skipped/failed.")}
        </div>
        <div class="info-card">
            <h3>HTML Comments</h3>
            {format_tech_detail(scan_data.get('html_comments', []), "No interesting HTML comments found or scan skipped/failed.")}
        </div>
    </div>
    <div class="info-card">
        <h3>WHOIS Information</h3>
        {format_tech_detail(scan_data.get('whois_info'), "WHOIS information not available or lookup failed.")}
    </div>
    '''
    if scan_data.get('errors'):
        errors_html = "<ul>" + "".join([f"<li><span class='status-badge status-error'>Error/Warning</span> {error}</li>" for error in scan_data['errors']]) + "</ul>"
        technical_details_html += f'''
        <div class="info-card" style="border-left: 5px solid #c0392b; background-color: #fdedec;">
            <h3>⚠️ Scan Errors & Warnings Logged</h3>
            {errors_html}
        </div>
        '''

    html_template_str = generate_html_report(scan_data)

    vuln_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0, 'UNKNOWN':0}
    for v_item in scan_data.get('vulnerabilities',[]): 
        vuln_counts[v_item.get('severity','UNKNOWN').upper()] +=1
    
    scan_summary_parts = [
        f"Scan initiated for <strong>{scan_data.get('url')}</strong> on {datetime.fromisoformat(scan_data['timestamp']).strftime('%B %d, %Y at %H:%M:%S UTC')}.",
        f"Resolved to IP: <strong>{scan_data.get('ip_address', 'N/A')}</strong>.",
        f"<strong>{len(scan_data.get('open_ports',[]))}</strong> open ports were identified among common services.",
        f"A total of <strong>{len(scan_data.get('vulnerabilities',[]))}</strong> potential vulnerabilities were flagged: "
        f"{vuln_counts['CRITICAL']} critical, {vuln_counts['HIGH']} high, {vuln_counts['MEDIUM']} medium, {vuln_counts['LOW']} low, and {vuln_counts['INFO'] + vuln_counts['UNKNOWN']} informational/unknown.",
        f"Login page analysis indicated presence: <strong>{'Yes' if scan_data.get('login_analysis', {}).get('detected') else 'No'}</strong>."
    ]
    if scan_data.get('errors'):
        scan_summary_parts.append(f"<span style='color: #c0392b;'><strong>{len(scan_data['errors'])} errors/warnings</strong> were logged during the scan (see Technical Details tab).</span>")
    scan_summary_text = " ".join(scan_summary_parts)


    return html_template_str.format(
        name=scan_data.get('name', 'N/A'),
        target_url=scan_data.get('url', '#'),
        timestamp=datetime.fromisoformat(scan_data['timestamp']).strftime('%Y-%m-%d %H:%M:%S UTC'),
        domain=scan_data.get('domain', 'N/A'),
        ip_address=scan_data.get('ip_address', 'N/A'),
        open_ports_count=len(scan_data.get('open_ports', [])),
        vulnerability_count=len(scan_data.get('vulnerabilities', [])),
        critical_vulns_count=vuln_counts['CRITICAL'],
        high_vulns_count=vuln_counts['HIGH'],
        scan_duration=scan_data.get('scan_duration', 0),
        login_detected_metric='Yes' if scan_data.get('login_analysis', {}).get('detected') else 'No',
        open_ports_html=open_ports_html,
        vulnerabilities_html=vulnerabilities_html,
        services_html=services_html,
        login_analysis_html=login_analysis_html,
        technical_details_html=technical_details_html,
        scan_summary_text=scan_summary_text
    )

def gather_info_enhanced(name: str, url: str) -> Dict[str, Any]:
    """Orchestrate a scan by calling the project modules, then create the reports."""
    logger.info(f"Starting Madi's Scanner for {name}: {url}")
    start_time = time.time()

    scan_data: Dict[str, Any] = {
        'name': name, 'url': url, 'timestamp': datetime.now().isoformat(),
        'domain': 'N/A', 'ip_address': 'N/A', 'open_ports': [], 'banner_data': [],
        'vulnerabilities': [],
        'login_analysis': {'detected': False, 'forms': [], 'indicators': [], 'login_links': [], 'error': None},
        'errors': [], 'scan_duration': 0, 'nmap_result': 'N/A', 'whois_info': 'N/A',
        'robots_content': 'N/A', 'security_headers': 'N/A', 'ssl_info': 'N/A',
        'csp_info': 'N/A', 'directories': [], 'js_secrets': [], 'html_comments': [],
        'brute_force_result': 'N/A'
    }

    try:
        url = url.strip()
        if not urlparse(url).scheme:
            url = "https://" + url
            logger.info(f"Scheme not provided, defaulting to https: {url}")
        scan_data['url'] = url

        # Domain (domain_name.py) and IP (ip_address.py) resolution via modules
        scan_data['domain'] = get_domain_name(scan_data['url'])
        domain_valid = (
            isinstance(scan_data['domain'], str)
            and bool(scan_data['domain'].strip())
            and scan_data['domain'] not in ('Invalid URL', 'N/A')
            and not scan_data['domain'].startswith('Error')
        )
        if not domain_valid:
            logger.error(f"Invalid URL or domain extraction failed: {url} ({scan_data['domain']})")
            scan_data['errors'].append(f"Invalid domain for {url}: {scan_data['domain']}")

        ip_valid = False
        if domain_valid:
            scan_data['ip_address'] = get_ip_address(scan_data['url'])
            ip_valid = (
                isinstance(scan_data['ip_address'], str)
                and scan_data['ip_address'] not in ('IP Address not found', 'Error resolving domain', 'N/A')
                and not scan_data['ip_address'].startswith('Error')
            )
            if not ip_valid:
                logger.warning(f"Could not resolve IP for domain: {scan_data['domain']}")

        logger.info(f"Target: {scan_data['url']}, Domain: {scan_data['domain']}, IP: {scan_data['ip_address']}")

        # Fetch page for login analysis (login_detect.py + EnhancedLoginDetector for form details)
        page_content = None
        http_session = requests.Session()
        http_session.headers.update({'User-Agent': "Madi's Scanner/3.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)"})
        try:
            test_url_https = url.replace('http://', 'https://', 1) if url.startswith('http://') else url
            try:
                response = http_session.get(test_url_https, timeout=DEFAULT_TIMEOUT, verify=True, allow_redirects=True)
                scan_data['url'] = response.url
                logger.info(f"Successfully connected to {scan_data['url']} (HTTPS)")
            except (requests.exceptions.SSLError, requests.exceptions.ConnectionError) as ssl_err:
                logger.warning(f"HTTPS connection to {test_url_https} failed ({ssl_err}). Trying fallback connection.")
                response = http_session.get(url, timeout=DEFAULT_TIMEOUT, verify=False, allow_redirects=True)
                scan_data['url'] = response.url
                logger.info(f"Connected to {scan_data['url']} (fallback connection)")

            response.raise_for_status()
            page_content = response.text
            if login_page_detected(page_content):
                logger.info("Quick login detection (login_detect.py): login keywords found in page")
            scan_data['login_analysis'] = EnhancedLoginDetector.detect_login_forms(page_content, scan_data['url'])
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to fetch main page {scan_data['url']}: {e}")
            scan_data['errors'].append(f"Main page fetch failed for {scan_data['url']}: {e}")
            scan_data['login_analysis']['error'] = str(e)

        vuln_signatures = load_vulnerability_signatures()

        # Module tasks executed in parallel (all signatures match the module files)
        tasks_to_submit = {
            get_robots_txt: (scan_data['url'],),
            check_security_headers: (scan_data['url'],),
            check_csp: (scan_data['url'],),
            dir_enum: (scan_data['url'],),
            extract_js_secrets: (scan_data['url'],),
            extract_html_comments: (scan_data['url'],),
        }
        task_name_map = {
            get_robots_txt: 'robots_content',
            check_security_headers: 'security_headers',
            check_csp: 'csp_info',
            dir_enum: 'directories',
            extract_js_secrets: 'js_secrets',
            extract_html_comments: 'html_comments',
        }

        if domain_valid:
            whois_domain = extract_domain(scan_data['url'])       # run_whois.py
            ssl_domain = urlparse(scan_data['url']).hostname or scan_data['domain']
            tasks_to_submit[get_whois_lookup] = (whois_domain,)   # external_whois_helper.py
            tasks_to_submit[check_ssl_expiry] = (ssl_domain,)     # ssl_checker.py
            task_name_map[get_whois_lookup] = 'whois_info'
            task_name_map[check_ssl_expiry] = 'ssl_info'

        if ip_valid:
            tasks_to_submit[get_nmap] = ('-F', scan_data['ip_address'])  # nmapping.py
            task_name_map[get_nmap] = 'nmap_result'

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            future_to_name = {
                executor.submit(func, *args): task_name_map[func]
                for func, args in tasks_to_submit.items()
            }
            for future in as_completed(future_to_name):
                task_name_result = future_to_name[future]
                try:
                    result = future.result()
                    # Format dicts returned by ssl_checker.py and csp_check.py for text/HTML display
                    if task_name_result == 'ssl_info' and isinstance(result, dict):
                        if result.get('valid'):
                            result = (f"SSL Valid: {result.get('status', 'N/A')}\n"
                                      f"Expires: {result.get('expires_on', 'N/A')} "
                                      f"({result.get('days_remaining', 'N/A')} days remaining)")
                        else:
                            result = f"SSL Error: {result.get('error', 'Unknown error')}\nStatus: {result.get('status', 'N/A')}"
                    elif task_name_result == 'csp_info' and isinstance(result, dict):
                        csp_lines = [
                            f"CSP Present: {result.get('csp_present', False)}",
                            f"Status: {result.get('status', 'N/A')}",
                        ]
                        if result.get('policy'):
                            csp_lines.append(f"Policy: {result['policy']}")
                        if result.get('issues'):
                            csp_lines.append('Issues:\n' + '\n'.join(str(i) for i in result['issues']))
                        result = '\n'.join(csp_lines)
                    elif task_name_result == 'js_secrets':
                        result = list(result) if isinstance(result, (list, tuple)) else ([result] if result else [])
                    elif task_name_result == 'directories':
                        result = list(result) if isinstance(result, (list, tuple)) else ([result] if result else [])
                    elif task_name_result == 'html_comments':
                        result = list(result) if isinstance(result, (list, tuple)) else ([result] if result else [])

                    scan_data[task_name_result] = result
                    logger.info(f"Completed task: {task_name_result}")
                except Exception as e:
                    logger.error(f"Task {task_name_result} failed: {e}", exc_info=False)
                    scan_data['errors'].append(f"Task {task_name_result} failed: {type(e).__name__} - {str(e)[:100]}")
                    scan_data[task_name_result] = f"Error: {type(e).__name__}"

        # Port scanning (openport.py), banner grabbing (banner.py), vulnerability analysis
        if ip_valid:
            try:
                scan_data['open_ports'] = check_open_ports(scan_data['ip_address'], DEFAULT_PORTS)
            except Exception as e_ports:
                logger.error(f"Open port check failed: {e_ports}")
                scan_data['errors'].append(f"Open port check failed: {e_ports}")
                scan_data['open_ports'] = []

            logger.info(f"Open ports on {scan_data['ip_address']}: {scan_data['open_ports']}")
            if scan_data['open_ports']:
                with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor_banners:
                    banner_futures = {
                        executor_banners.submit(banner_grab_improved, scan_data['ip_address'], port): port
                        for port in scan_data['open_ports']
                    }
                    for future in as_completed(banner_futures):
                        port_res = banner_futures[future]
                        try:
                            scan_data['banner_data'].append(future.result())
                        except Exception as e_banner:
                            logger.error(f"Banner grab for port {port_res} failed: {e_banner}")
                            scan_data['banner_data'].append({
                                'port': port_res, 'banner': f'Error: {e_banner}', 'service': {}, 'status': 'error'
                            })
                scan_data['banner_data'].sort(key=lambda b: b.get('port', 0))

            try:
                scan_data['vulnerabilities'] = analyze_vulnerabilities_enhanced(scan_data['banner_data'], vuln_signatures)
            except Exception as e_vuln:
                logger.error(f"Vulnerability analysis failed: {e_vuln}")
                scan_data['errors'].append(f"Vulnerability analysis failed: {e_vuln}")
        else:
            logger.warning("Skipping IP-dependent scans (ports, banners, vulns) due to IP resolution failure.")

        # Login brute force (login_bruteforce.py)
        if scan_data['login_analysis'].get('detected') and scan_data['login_analysis'].get('forms'):
            login_target_url = scan_data['login_analysis']['forms'][0].get('action')
            login_target_url = urljoin(scan_data['url'], login_target_url) if login_target_url else scan_data['url']

            user_wl = os.path.join(WORDLIST_DIR, 'usernames.txt')
            pass_wl = os.path.join(WORDLIST_DIR, 'passwords.txt')
            if os.path.exists(user_wl) and os.path.exists(pass_wl):
                logger.info(f"Login form detected. Calling login_bruteforce module on {login_target_url}")
                try:
                    scan_data['brute_force_result'] = run_hatch_login_test(login_target_url, None, user_wl, pass_wl)
                except Exception as e_brute:
                    logger.error(f"Login brute-force test failed: {e_brute}")
                    scan_data['brute_force_result'] = f"Brute-force test error: {e_brute}"
                    scan_data['errors'].append(f"Brute-force test error: {e_brute}")
            else:
                scan_data['brute_force_result'] = "Skipping brute-force: wordlist files not found."
        else:
            scan_data['brute_force_result'] = "Login page not detected or no forms. Skipping brute-force."

    except Exception as e_critical:
        logger.critical(f"CRITICAL ERROR during scan for {name} ({url}): {e_critical}", exc_info=True)
        scan_data['errors'].append(f"FATAL SCAN ERROR: {e_critical}")
    finally:
        scan_data['scan_duration'] = round(time.time() - start_time, 2)
        logger.info(f"Scan for {name} completed in {scan_data['scan_duration']}s. Generating reports...")
        create_enhanced_reports(scan_data)

    return scan_data

def create_enhanced_reports(scan_data: Dict):
    sane_name = re.sub(r'[^\w\-_.]', '_', scan_data['name'])
    timestamp_dt = datetime.fromisoformat(scan_data['timestamp'])
    project_dir = os.path.join(ROOT_DIR, f"{sane_name}_{timestamp_dt.strftime('%Y%m%d_%H%M%S')}")

    try:
        create_dir(project_dir)

        def safe_write_report_item(filepath, content_data):
            content_str = "N/A"
            if isinstance(content_data, (list, tuple)):
                content_str = "\n".join(map(str, content_data)) if content_data else "No data."
            elif isinstance(content_data, dict):
                try:
                    content_str = json.dumps(content_data, indent=2, default=str) if content_data else "No data."
                except TypeError: # Handle non-serializable dicts gracefully for text reports
                    content_str = str(content_data) if content_data else "No data (non-serializable)."
            elif content_data is not None:
                content_str = str(content_data)
            write_file(filepath, content_str)

        report_items_map = {
            "target_url.txt": scan_data['url'], "domain_name.txt": scan_data['domain'],
            "ip_address.txt": scan_data['ip_address'], "nmap_scan.txt": scan_data['nmap_result'],
            "robots_txt.txt": scan_data['robots_content'], "whois_info.txt": scan_data['whois_info'],
            "open_ports.txt": scan_data['open_ports'], "security_headers.txt": scan_data['security_headers'],
            "ssl_info.txt": scan_data['ssl_info'], "csp_info.txt": scan_data['csp_info'],
            "directory_enum.txt": scan_data['directories'], "js_secrets.txt": scan_data['js_secrets'],
            "html_comments.txt": scan_data['html_comments'],
            "login_bruteforce_test.txt": scan_data['brute_force_result'],
            "scan_errors.txt": scan_data['errors'],
            "scan_duration.txt": f"Scan completed in {scan_data['scan_duration']} seconds."
        }
        for filename, data_item in report_items_map.items():
            safe_write_report_item(os.path.join(project_dir, filename), data_item)

        # Banners text report
        banner_text_parts = []
        for bd in scan_data.get('banner_data', []):
            svc = bd.get('service', {})
            svc_str = f"Service: {svc.get('name', 'N/A')}"
            if svc.get('product'): svc_str += f" (Product: {svc['product']}{' v'+svc['version'] if svc.get('version') else ''})"
            banner_text_parts.append(f"Port {bd.get('port','N/A')} (Status: {bd.get('status','N/A')}):\n{svc_str}\nBanner:\n{bd.get('banner','N/A')}\n---")
        safe_write_report_item(os.path.join(project_dir, "service_banners.txt"), "\n\n".join(banner_text_parts) if banner_text_parts else "No banners collected.")

        # Vulnerabilities text report
        vuln_text_parts = []
        for v in scan_data.get('vulnerabilities', []):
            vuln_text_parts.append(
                f"Severity: {v.get('severity', 'N/A')} - Port: {v.get('port', 'N/A')}\n"
                f"Product: {v.get('product', 'N/A')} {v.get('version', '')}\n"
                f"CVE ID: {v.get('cve_id', 'N/A')} (Score: {v.get('cve_score', 'N/A')})\n"
                f"Description: {v.get('description', 'N/A')}\nSource: {v.get('source', 'N/A')}\n"
                f"Details: {v.get('url', '#')}\nBanner Snippet:\n{str(v.get('banner', 'N/A'))[:200]}...\n---"
            )
        safe_write_report_item(os.path.join(project_dir, "vulnerabilities_summary.txt"), "\n\n".join(vuln_text_parts) if vuln_text_parts else "No vulnerabilities detected.")
        
        # Login analysis text report
        login_info_rep = scan_data.get('login_analysis', {})
        login_text_rep = f"Login Page Detected: {'Yes' if login_info_rep.get('detected') else 'No'}\n"
        if login_info_rep.get('forms'):
            login_text_rep += f"Forms ({len(login_info_rep['forms'])}):\n" + "\n".join([f"  - Action: {f.get('action','N/A')}, Method: {f.get('method','N/A')}" for f in login_info_rep['forms'][:3]])
            if len(login_info_rep['forms']) > 3: login_text_rep += "\n  ... (more forms in JSON/HTML)"
        if login_info_rep.get('login_links'):
            login_text_rep += f"\nPotential Links ({len(login_info_rep['login_links'])}):\n" + "\n".join([f"  - {l}" for l in login_info_rep['login_links'][:5]])
        if login_info_rep.get('indicators'):
            login_text_rep += f"\nIndicators:\n" + "\n".join([f"  - {i}" for i in login_info_rep['indicators'][:5]])
        if login_info_rep.get('error'): login_text_rep += f"\nError: {login_info_rep['error']}"
        safe_write_report_item(os.path.join(project_dir, "login_analysis_details.txt"), login_text_rep)

        # JSON report
        json_file = os.path.join(project_dir, "scan_report_data.json")
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(scan_data, f, indent=2, ensure_ascii=False, default=str)

        # HTML report
        html_content = generate_complete_html_report(scan_data)
        html_file = os.path.join(project_dir, f"MadiScanner_Report_{sane_name}.html")
        with open(html_file, 'w', encoding='utf-8') as f: f.write(html_content)

        logger.info(f"Reports created in: {project_dir}")
        print_scan_summary(scan_data, project_dir, html_file)

    except Exception as e_report:
        logger.error(f"Failed to create reports for {sane_name}: {e_report}", exc_info=True)
        print(f"Error creating reports for {sane_name}: {e_report}")

def print_scan_summary(scan_data: Dict, project_dir: str, html_file_path: str):
    print(f"\n{'='*70}")
    print(f" Madi's Scanner Report Summary: {scan_data['name']} ")
    print(f"{'='*70}")
    print(f"🎯 Target: {scan_data['url']}")
    print(f"🌐 Domain: {scan_data.get('domain', 'N/A')}")
    print(f"📍 IP Address: {scan_data.get('ip_address', 'N/A')}")
    print(f"🔌 Open Ports: {len(scan_data['open_ports'])} {scan_data['open_ports']}")
    
    vuln_counts_summary = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0, 'UNKNOWN':0}
    for v_item_sum in scan_data.get('vulnerabilities',[]): 
        vuln_counts_summary[v_item_sum.get('severity','UNKNOWN').upper()] +=1
    print(f"🚨 Vulnerabilities: {len(scan_data.get('vulnerabilities',[]))} detected "
          f"(C:{vuln_counts_summary['CRITICAL']}, H:{vuln_counts_summary['HIGH']}, M:{vuln_counts_summary['MEDIUM']})")
    
    print(f"🔐 Login Pages: {'Yes' if scan_data.get('login_analysis', {}).get('detected') else 'No'}")
    print(f"⏱️  Scan Duration: {scan_data['scan_duration']} seconds")
    print(f"📁 Results Directory: {project_dir}")
    print(f"📊 HTML Report: {html_file_path}")
    if scan_data.get('errors'):
        print(f"⚠️  Errors/Warnings: {len(scan_data['errors'])}. Check '{os.path.join(project_dir, 'scan_errors.txt')}' and log file.")
    print(f"{'='*70}\n")

def gather_info(name: str, url: str):
    """Backwards compatibility wrapper."""
    return gather_info_enhanced(name, url)


def run_batch_scan(targets: List[Tuple[str, str]]):
    logger.info(f"Starting Madi's Scanner batch scan for {len(targets)} targets.")
    total_targets = len(targets)
    for i, (name, url) in enumerate(targets, 1):
        print(f"\n{'='*20} Processing Target {i}/{total_targets}: {name} ({url}) {'='*20}")
        try:
            gather_info_enhanced(name, url)
        except Exception as e_batch_item:
            logger.error(f"Critical error during batch scan for {name} ({url}): {e_batch_item}", exc_info=True)
            print(f"❌ Failed to complete scan for {name} due to a critical error: {e_batch_item}")

        if i < total_targets:
            delay = 10
            logger.info(f"Waiting for {delay} seconds before next scan...")
            time.sleep(delay)
    logger.info("Batch scan finished.")


def main(argv: Optional[List[str]] = None) -> int:
    """Command-line entry point.

    Usage examples:
        python python/main.py https://example.com
        python python/main.py https://example.com --name ExampleSite
        python python/main.py https://one.test https://two.test
    """
    parser = argparse.ArgumentParser(description="Madi's Scanner v3.0 (modular scan orchestrator)")
    parser.add_argument('targets', nargs='*', help='Target URL(s), e.g. https://example.com')
    parser.add_argument('--name', '-n', default=None, help='Report label for a single target')
    args = parser.parse_args(argv)

    target_urls = list(args.targets)
    if not target_urls and sys.stdin.isatty():
        typed_url = input('Enter target URL to scan: ').strip()
        if typed_url:
            target_urls.append(typed_url)
    if not target_urls:
        parser.print_help()
        return 2

    print("🚀 Starting Madi's Scanner v3.0 🚀")
    print("Enhanced Reconnaissance & Vulnerability Analysis Tool")
    print("-" * 70)
    create_dir(ROOT_DIR)

    if len(target_urls) == 1:
        target_url = target_urls[0]
        scan_name = args.name
        if not scan_name:
            normalized = target_url if urlparse(target_url).scheme else f"https://{target_url}"
            scan_name = extract_domain(normalized) or urlparse(normalized).netloc or 'scan'
        gather_info_enhanced(scan_name, target_url)
    else:
        batch_targets = []
        for target in target_urls:
            normalized = target if urlparse(target).scheme else f"https://{target}"
            label = urlparse(normalized).netloc or target
            batch_targets.append((label, target))
        run_batch_scan(batch_targets)

    print("\n✅ Madi's Scanner execution finished.")
    print(f"Check the log file 'madis_scanner.log' and reports in '{ROOT_DIR}'.")
    return 0


if __name__ == '__main__':
    sys.exit(main())
