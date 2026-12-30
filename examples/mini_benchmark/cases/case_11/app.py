import requests


def fetch_remote():
    target = input("URL: ")
    response = requests.get(target, timeout=3)
    return response.text
