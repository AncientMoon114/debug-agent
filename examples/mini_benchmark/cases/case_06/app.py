from pathlib import Path


ROOT = Path("/srv/docs")


def read_document():
    choice = input("Document name: ")
    if choice == "guide":
        path = ROOT / "guide.txt"
    elif choice == "faq":
        path = ROOT / "faq.txt"
    else:
        raise ValueError("Unknown document")
    with open(path, "r", encoding="utf-8") as document:
        return document.read()
