import ast
from pathlib import Path

import pytest

from audit_agent.pocgen import build_poc
from audit_agent.schemas import Candidate

FILES = {
    "src/store.py": (
        '"""Database helper."""\n'
        "import sqlite3\n\n"
        "def init_db():\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    return conn\n\n"
        "def lookup(conn, name):\n"
        "    cursor = conn.cursor()\n"
        "    query = f\"SELECT id FROM items WHERE name = '{name}'\"\n"
        "    cursor.execute(query)\n"
        "    return cursor.fetchall()\n"
    ),
    "src/runner.py": (
        '"""Command helper."""\n'
        "import subprocess\n\n"
        "def check_host(host):\n"
        "    cmd = f'echo checking {host}'\n"
        "    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n"
    ),
    "src/files.py": (
        '"""File helper."""\n'
        "import os\n\n"
        "BASE_DIR = './data'\n\n"
        "def read_doc(rel_name):\n"
        "    with open(os.path.join(BASE_DIR, rel_name)) as handle:\n"
        "        return handle.read()\n"
    ),
    "src/codec.py": (
        '"""Decoder."""\n'
        "import pickle\n\n"
        "def decode_state(raw_bytes):\n"
        "    return pickle.loads(raw_bytes)\n"
    ),
    "src/auth.py": (
        '"""Signing."""\n\n'
        "DEFAULT_SIGNING_KEY = 'literal-signing-secret-value'\n\n"
        "def get_signing_key():\n"
        "    return DEFAULT_SIGNING_KEY\n"
    ),
    "src/fetch.py": (
        '"""Fetcher."""\n'
        "import urllib.request\n\n"
        "def fetch_url(target_url):\n"
        "    with urllib.request.urlopen(target_url, timeout=3) as resp:\n"
        "        return resp.read()\n"
    ),
    "src/view.py": (
        '"""Renderer."""\n\n'
        "def render_banner(username):\n"
        "    return f'<div class=\"banner\">Welcome, {username}</div>'\n"
    ),
}

CASES = [
    ("src/store.py", 10, "CWE-89"),
    ("src/runner.py", 6, "CWE-78"),
    ("src/files.py", 8, "CWE-22"),
    ("src/codec.py", 5, "CWE-502"),
    ("src/auth.py", 3, "CWE-798"),
    ("src/fetch.py", 6, "CWE-918"),
    ("src/view.py", 4, "CWE-79"),
]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    for name, text in FILES.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("relative,line,cwe", CASES)
def test_generated_poc_is_runnable_and_target_free(repo, relative, line, cwe):
    candidate = Candidate(candidate_id="c1", file=relative, line=line, cwe=cwe,
                          source="fixture", message="fixture candidate")
    spec = build_poc(repo, candidate)
    assert spec is not None, f"no PoC generated for {cwe}"
    compile(spec.code, "<poc>", "exec")
    # The teacher executes the script from a temporary directory; it must set up
    # its own import path and must not depend on grading-side oracle values.
    assert "sys.path.insert" in spec.code
    assert "importlib.util.spec_from_file_location" in spec.code
    assert "ORACLE" not in spec.code and "SAFE_" not in spec.code
    assert spec.expected_effect


def test_unsupported_cwe_yields_no_poc(repo):
    candidate = Candidate(candidate_id="c1", file="src/view.py", line=4, cwe="CWE-999",
                          source="fixture", message="fixture candidate")
    assert build_poc(repo, candidate) is None


@pytest.mark.parametrize("path", ["../escape.py", "/etc/passwd", "C:/private.py"])
def test_candidate_paths_outside_the_repository_are_rejected(path):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Candidate(candidate_id="c1", file=path, line=1, cwe="CWE-79",
                  source="fixture", message="fixture candidate")


def test_module_level_secret_uses_the_getter(repo):
    candidate = Candidate(candidate_id="c1", file="src/auth.py", line=3, cwe="CWE-798",
                          source="fixture", message="fixture candidate")
    spec = build_poc(repo, candidate)
    assert spec is not None
    tree = ast.parse(spec.code)
    assert any(isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "get_signing_key"
               for node in ast.walk(tree))
