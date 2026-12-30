import pickle


def load_record():
    blob = input("Serialized record: ").encode("latin1")
    return pickle.loads(blob)
