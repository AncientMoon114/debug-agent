import os


def service_credential():
    return os.environ.get("SERVICE_API_KEY")
