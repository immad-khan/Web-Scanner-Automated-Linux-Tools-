import re
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin

def extract_js_secrets(url):
    """
    Analyzes external JavaScript files of a website to detect potential secrets.
    
    Args:
        url (str): The target website URL.
        
    Returns:
        list: A list of findings with potential secret exposures.
    """
    try:
        response = requests.get(url, timeout=10)
        soup = BeautifulSoup(response.text, 'html.parser')
        js_urls = []
        findings = []
        keywords = ['apikey', 'token', 'secret', 'access_key', 'auth', 'password']

        for script in soup.find_all('script'):
            src = script.get('src')
            if src:
                js_url = urljoin(url, src)
                js_urls.append(js_url)

        for js_url in js_urls:
            try:
                js_response = requests.get(js_url, timeout=5)
                for i, line in enumerate(js_response.text.splitlines()):
                    for keyword in keywords:
                        if re.search(keyword, line, re.IGNORECASE):
                            findings.append(f"{js_url} [Line {i + 1}]: {line.strip()}")
            except requests.RequestException:
                findings.append(f"Could not retrieve: {js_url}")

        return findings or ["No secrets found in JS files."]
    except Exception as e:
        return [f"Error during JS analysis: {e}"]
