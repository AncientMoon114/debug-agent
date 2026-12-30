import sys

from audit_agent import semgrep_utils
from audit_agent.semgrep_utils import find_semgrep_executable, group_overlapping_findings


def test_explicit_executable_is_used(tmp_path):
    exe = tmp_path / "semgrep"
    exe.write_text("", encoding="utf-8")
    assert find_semgrep_executable(explicit=str(exe)) == str(exe.resolve())
    assert find_semgrep_executable(explicit=str(tmp_path / "missing")) is None


def test_path_lookup(monkeypatch):
    monkeypatch.setattr(semgrep_utils.shutil, "which", lambda name: "/usr/bin/semgrep")
    assert find_semgrep_executable() == "/usr/bin/semgrep"


def test_falls_back_to_active_python_script_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(semgrep_utils.shutil, "which", lambda name: None)
    scripts = tmp_path / ("Scripts" if sys.platform == "win32" else "bin")
    scripts.mkdir()
    name = "semgrep.exe" if sys.platform == "win32" else "semgrep"
    (scripts / name).write_text("", encoding="utf-8")
    monkeypatch.setattr(semgrep_utils.sys, "executable", str(scripts / "python.exe"))
    assert find_semgrep_executable() == str((scripts / name).resolve())


def test_overlapping_findings_are_grouped_by_file_cwe_and_span():
    records = [
        {"file": "a.py", "cwe": "CWE-89", "line": 5, "_span_start": 5, "_span_end": 6},
        {"file": "a.py", "cwe": "CWE-89", "line": 6, "_span_start": 6, "_span_end": 7},
        {"file": "a.py", "cwe": "CWE-89", "line": 9, "_span_start": 9, "_span_end": 9},
        {"file": "a.py", "cwe": "CWE-78", "line": 5, "_span_start": 5, "_span_end": 6},
        {"file": "b.py", "cwe": "CWE-89", "line": 5},
    ]
    groups = group_overlapping_findings(records)
    sizes = sorted(len(g) for g in groups)
    assert sizes == [1, 1, 1, 2]
    merged = next(g for g in groups if len(g) == 2)
    assert {r["line"] for r in merged} == {5, 6}


def test_line_only_record_is_treated_as_one_line_span():
    records = [{"file": "a.py", "cwe": "CWE-89", "line": 5},
               {"file": "a.py", "cwe": "CWE-89", "line": 5, "_span_start": 5, "_span_end": 5}]
    groups = group_overlapping_findings(records)
    assert len(groups) == 1 and len(groups[0]) == 2
