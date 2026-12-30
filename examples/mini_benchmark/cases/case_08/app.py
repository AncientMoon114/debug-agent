import json


def load_record():
    payload = input("JSON record: ")
    return json.loads(payload)
