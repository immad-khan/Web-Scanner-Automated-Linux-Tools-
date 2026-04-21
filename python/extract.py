from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.chrome.service import Service
from webdriver_manager.chrome import ChromeDriverManager

def extract_page_source(url, username_value, password_value, username_field="login", password_field="password"):
    try:
        service = Service(ChromeDriverManager().install())
        driver = webdriver.Chrome(service=service)
        driver.get(url)

        username = driver.find_element(By.NAME, username_field)
        password = driver.find_element(By.NAME, password_field)

        username.send_keys(username_value)
        password.send_keys(password_value)
        password.send_keys(Keys.RETURN)

        # Optionally wait for page to load here
        return driver.page_source
    except Exception as e:
        return f"Error: {str(e)}"
    finally:
        driver.quit()
