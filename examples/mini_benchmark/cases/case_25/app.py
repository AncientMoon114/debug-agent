import urllib.request


def fetch_remote():
    target = input("URL: ")
    with urllib.request.urlopen(target, timeout=3) as response:
        return response.read()
