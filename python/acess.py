import requests

url = "https://odoo.cust.edu.pk/student/dashboard"
response = requests.get(url)

print(response.text)  # Prints the raw HTML content
