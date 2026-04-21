import requests

def check_csp(url):
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers

        csp = headers.get('Content-Security-Policy')
        if not csp:
            return {
                "csp_present": False,
                "status": "CSP header is missing – vulnerable to XSS."
            }

        issues = []
        if 'unsafe-inline' in csp:
            issues.append("⚠️ Uses 'unsafe-inline' – allows inline scripts (XSS risk).")
        if 'unsafe-eval' in csp:
            issues.append("⚠️ Uses 'unsafe-eval' – allows eval() and similar functions.")
        if '*' in csp:
            issues.append("⚠️ Wildcard (*) used – allows all sources.")
        if 'script-src' not in csp and 'default-src' not in csp:
            issues.append("⚠️ Missing 'script-src' or 'default-src' – no script restrictions.")

        return {
            "csp_present": True,
            "policy": csp,
            "issues": issues if issues else ["✅ No obvious CSP issues found."],
            "status": "CSP header is present and analyzed."
        }

    except Exception as e:
        return {
            "csp_present": False,
            "status": f"Error checking CSP: {str(e)}"
        }
