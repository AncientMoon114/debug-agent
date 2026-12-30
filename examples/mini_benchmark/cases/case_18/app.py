import shlex
import subprocess


def display_text():
    text = input("Text: ")
    command = f"printf '%s\\n' {shlex.quote(text)}"
    return subprocess.run(command, shell=True, capture_output=True, text=True)
