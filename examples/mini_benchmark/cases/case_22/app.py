import yaml


def load_settings():
    payload = input("YAML settings: ")
    return yaml.safe_load(payload)
