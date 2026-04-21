import ssl
import socket
from datetime import datetime

def check_ssl_expiry(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_left = (expiry_date - datetime.utcnow()).days

                return {
                    "valid": True,
                    "expires_on": expiry_date.strftime('%Y-%m-%d'),
                    "days_remaining": days_left,
                    "status": "OK" if days_left > 30 else "Expiring Soon"
                }

    except Exception as e:
        return {
            "valid": False,
            "error": str(e),
            "status": "SSL Certificate could not be verified"
        }
