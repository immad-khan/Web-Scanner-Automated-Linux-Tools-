import requests
from bs4 import BeautifulSoup
import re

def scan_forms_and_cookies(url):
    try:
        session = requests.Session()
        response = session.get(url, timeout=10)
        soup = BeautifulSoup(response.text, 'html.parser')

        # --- 1. Extract Form Details ---
        forms = soup.find_all('form')
        form_details = []
        for form in forms:
            action = form.get('action')
            method = form.get('method', 'GET').upper()
            inputs = []
            for input_tag in form.find_all('input'):
                input_type = input_tag.get('type', 'text')
                name = input_tag.get('name')
                inputs.append({'type': input_type, 'name': name})
            form_details.append({
                'action': action,
                'method': method,
                'inputs': inputs
            })

        # --- 2. Check Cookies for Secure/HttpOnly ---
        cookie_warnings = []
        for cookie in session.cookies:
            if not cookie.secure:
                cookie_warnings.append(f"⚠️ Cookie '{cookie.name}' is not marked Secure")
            # Note: HttpOnly cannot be checked from here with `requests`

        # --- 3. Detect Common Error Signatures ---
        errors_found = []
        error_signatures = [
            "sql syntax", "mysql_fetch", "ORA-", "unexpected error", "exception", "fatal error"
        ]
        for pattern in error_signatures:
            if re.search(pattern, response.text, re.IGNORECASE):
                errors_found.append(f"⚠️ Found error pattern: {pattern}")

        return {
            'forms': form_details,
            'cookie_warnings': cookie_warnings,
            'error_signatures': errors_found
        }

    except Exception as e:
        return {'error': f"Failed to scan forms and cookies: {str(e)}"}
