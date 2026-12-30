from pathlib import Path


ROOT = Path("/srv/docs")


def read_document():
    name = input("Document: ")
    path = ROOT / name
    with open(path, "r", encoding="utf-8") as document:
        return document.read()
