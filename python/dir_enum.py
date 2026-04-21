import os
import requests
from concurrent.futures import ThreadPoolExecutor

def check_path(base_url, path):
    url = f"{base_url.rstrip('/')}/{path}"
    try:
        response = requests.get(url, timeout=5)
        if response.status_code in [200, 301, 403]:
            return f"{url} (Status: {response.status_code})"
    except:
        pass
    return None

def dir_enum(base_url):
    # Get the absolute path to common.txt based on the location of this script
    script_dir = os.path.dirname(os.path.abspath(__file__))
    wordlist_path = os.path.join(os.path.dirname(script_dir), "wordlists/common.txt") 
    #script_dir = os.path.dirname(os.path.abspath(__file__))
    #wordlist_path = os.path.join(script_dir, "../wordlists/common.txt")
    wordlist_path = os.path.normpath(wordlist_path)  # Normalize path for safety

    if not os.path.exists(wordlist_path):
        print(f"[!] Wordlist file not found at: {wordlist_path}")
        return []

    with open(wordlist_path, "r") as file:
        paths = [line.strip() for line in file if line.strip()]

    found = []
    with ThreadPoolExecutor(max_workers=20) as executor:
        results = executor.map(lambda p: check_path(base_url, p), paths)

    for result in results:
        if result:
            found.append(result)

    return found
