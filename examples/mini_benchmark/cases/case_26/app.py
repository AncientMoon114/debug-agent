import requests


SERVICE_ENDPOINTS = {
    "status": "https://status.example.invalid/health",
    "docs": "https://docs.example.invalid/version",
}


def fetch_service():
    choice = input("Service name: ")
    target = SERVICE_ENDPOINTS.get(choice)
    if target is None:
        raise ValueError("Unknown service")
    return requests.get(target, timeout=3, allow_redirects=False).text
