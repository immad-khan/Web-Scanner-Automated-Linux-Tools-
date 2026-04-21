def login_page_detected(html_content):
    keywords = ["login", "signin", "username", "password"]
    return any(keyword in html_content.lower() for keyword in keywords)
