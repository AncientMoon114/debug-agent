import yaml


def load_settings():
    payload = input("YAML settings: ")
    return yaml.load(payload, Loader=yaml.Loader)
