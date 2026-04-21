import requests

def check_security_headers(url):
    """Checks common HTTP security headers and flags missing ones."""
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers

        required_headers = {
            'Content-Security-Policy': 'Helps mitigate XSS and injection attacks.',
            'Strict-Transport-Security': 'Enforces secure (HTTPS) connections to the server.',
            'X-Content-Type-Options': 'Prevents MIME-sniffing vulnerabilities.',
            'X-Frame-Options': 'Protects against clickjacking attacks.',
            'X-XSS-Protection': 'Enables the browser’s XSS filtering.',
            'Referrer-Policy': 'Controls how much referrer information is included with requests.',
            'Permissions-Policy': 'Restricts use of browser features like mic, camera, etc.'
        }

        missing = {}
        found = {}

        for header, reason in required_headers.items():
            if header not in headers:
                missing[header] = reason
            else:
                found[header] = headers[header]

        report = "🔍 Security Header Analysis:\n\n"
        if found:
            report += "✅ Present Headers:\n"
            for h, val in found.items():
                report += f"  - {h}: {val}\n"
            report += "\n"

        if missing:
            report += "❌ Missing Security Headers:\n"
            for h, why in missing.items():
                report += f"  - {h}: {why}\n"
        else:
            report += "🎉 All recommended security headers are present."

        return report

    except requests.exceptions.RequestException as e:
        return f"⚠️ Error accessing {url}: {str(e)}"
