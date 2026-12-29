import requests


def fetch_url(user_url):
    response = requests.get(user_url)
    return response.text
