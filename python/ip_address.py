import socket
from urllib.parse import urlparse

def get_ip_address(url):
    parsed_url = urlparse(url)
    domain = parsed_url.netloc or parsed_url.path
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return "IP Address not found"

# Example:
# print(get_ip_address("https://admission.cust.edu.pk/website/info"))
