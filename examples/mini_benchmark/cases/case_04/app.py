import ipaddress
import subprocess


def check_host():
    host = input("Host: ")
    address = ipaddress.ip_address(host)
    return subprocess.run(
        ["ping", "-c", "1", str(address)], capture_output=True, text=True
    )
