import flask


def download_document():
    filename = input("Document: ")
    return flask.send_file(filename)
