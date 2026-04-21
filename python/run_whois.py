from urllib.parse import urlparse
import external_whois_helper  # 👈 Import real WHOIS logic from another file

def extract_domain(input_str):
    if not input_str.startswith(("http://", "https://")):
        input_str = "http://" + input_str
    parsed_url = urlparse(input_str)
    return parsed_url.netloc.replace("www.", "")

def main():
    input_url = "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
    domain = extract_domain(input_url)

    result = external_whois_helper.lookup_domain(domain)
    print(f"\nWHOIS Data for {domain}:\n{'-' * 40}\n{result}\n{'-' * 40}")

if __name__ == "__main__":
    main()
