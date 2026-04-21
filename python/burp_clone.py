import requests
from bs4 import BeautifulSoup
import re

def scan_forms_and_cookies(url):
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112 Safari/537.36'
        }

        session = requests.Session()
        response = session.get(url, headers=headers, timeout=10)
        soup = BeautifulSoup(response.text, 'html.parser')

        # --- 1. Scan Forms ---
        forms = soup.find_all('form')
        form_details = []
        for idx, form in enumerate(forms, start=1):
            action = form.get('action', 'Not specified')
            method = form.get('method', 'GET').upper()
            inputs = []
            for input_tag in form.find_all('input'):
                input_type = input_tag.get('type', 'text')
                name = input_tag.get('name', 'Unnamed')
                inputs.append({'type': input_type, 'name': name})

            form_details.append({
                'form_number': idx,
                'action': action,
                'method': method,
                'inputs': inputs
            })

        # --- 2. Check Cookies ---
        cookie_warnings = []
        if session.cookies:
            for cookie in session.cookies:
                if not cookie.secure:
                    cookie_warnings.append(f"⚠️ Cookie '{cookie.name}' is not marked as Secure")
                cookie_warnings.append(f"ℹ️ Cookie found: {cookie.name} = {cookie.value}")
        else:
            cookie_warnings.append("No cookies were set by the server.")

        # --- 3. Error Signatures in HTML ---
        errors_found = []
        common_errors = ["sql syntax", "mysql_fetch", "ORA-", "unexpected error", "exception"]
        for error in common_errors:
            if re.search(error, response.text, re.IGNORECASE):
                errors_found.append(f"Found error pattern in response: '{error}'")

        return {
            'forms': form_details,
            'cookies': cookie_warnings,
            'error_signatures': errors_found
        }

    except Exception as e:
        return {'error': f"❌ Exception occurred while scanning: {str(e)}"}
