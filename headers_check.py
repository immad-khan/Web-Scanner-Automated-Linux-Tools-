import requests

def check_security_headers(url):
    """Checks common HTTP security headers and flags missing ones."""
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers

        required_headers = {
            'Content-Security-Policy': 'Prevents XSS and data injection',
            'Strict-Transport-Security': 'Enforces HTTPS',
            'X-Content-Type-Options': 'Prevents MIME-type sniffing',
            'X-Frame-Options': 'Prevents clickjacking',
            'X-XSS-Protection': 'Enables XSS filter in browsers',
            'Referrer-Policy': 'Controls referer information sent',
            'Permissions-Policy': 'Restricts browser features like mic/cam'
        }

        missing = {}
        for header, reason in required_headers.items():
            if header not in headers:
                missing[header] = reason

        if missing:
            report = "❌ Missing Security Headers:\n"
            for h, why in missing.items():
                report += f"- {h}: {why}\n"
        else:
            report = "✅ All essential security headers are present."

        return report

    except requests.exceptions.RequestException as e:
        return f"Error accessing {url}: {str(e)}"
