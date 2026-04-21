import requests
from bs4 import BeautifulSoup, Comment

def extract_html_comments(url):
    try:
        response = requests.get(url, timeout=10)
        soup = BeautifulSoup(response.text, 'html.parser')
        comments = soup.find_all(string=lambda text: isinstance(text, Comment))
        return [comment.strip() for comment in comments if comment.strip()]
    except Exception as e:
        return [f"Error extracting comments: {e}"]
