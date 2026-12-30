import os


def search_logs():
    phrase = input("Search phrase: ")
    return os.popen(f"grep -R {phrase} /srv/logs").read()
