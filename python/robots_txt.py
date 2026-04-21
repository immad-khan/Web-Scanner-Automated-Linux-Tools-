import urllib.request 

def get_robots_txt(url):
    # Ensure the URL ends with a slash
    if url.endswith('/'):
        path = url
    else:
        path = url + '/'

    try:
        # Open and read the robots.txt file
        req = urllib.request.urlopen(path + "robots.txt")
        data = req.read().decode('utf-8')
        return data
    except Exception as e:
        return f"Error: {e}"

# Example usage
#print(get_robots_txt("https://www.google.com"))
