import requests


def fetch_service():
    choice = input("Service name: ")
    if choice == "status":
        target = "https://status.example.invalid/health"
    elif choice == "docs":
        target = "https://docs.example.invalid/version"
    else:
        raise ValueError("Unknown service")
    response = requests.get(target, timeout=3)
    return response.text
