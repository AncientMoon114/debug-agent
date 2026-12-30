import subprocess


def check_host():
    host = input("Host: ")
    command = f"ping -c 1 {host}"
    return subprocess.run(command, shell=True, capture_output=True, text=True)
