import requests

def dir_enum(base_url, wordlist=None):
    if not wordlist:
        # Default list of sensitive paths
        wordlist = ['.git/', '.env', 'admin/', 'config/', 'backup/', 'test/', 'login/']

    exposed_paths = []

    for path in wordlist:
        url = base_url.rstrip('/') + '/' + path
        try:
            response = requests.get(url, timeout=3)
            if response.status_code in [200, 301, 302]:
                exposed_paths.append(f"{path} (Status: {response.status_code})")
        except requests.exceptions.RequestException:
            continue

    return exposed_paths

# Example usage:
# print(dir_enum("https://example.com"))
