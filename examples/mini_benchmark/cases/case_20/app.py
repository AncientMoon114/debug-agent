import flask
from pathlib import Path


ROOT = Path("/srv/docs")
FILES = {"guide": "guide.txt", "faq": "faq.txt"}


def download_document():
    choice = input("Document name: ")
    if choice not in FILES:
        raise ValueError("Unknown document")
    path = ROOT / FILES[choice]
    return flask.send_file(path)
