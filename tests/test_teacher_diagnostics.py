import json
import sys

from audit_agent import teacher_diagnostics
from audit_agent.tools import AuditTools


def test_diagnostics_rerun_without_model(tmp_path, monkeypatch, capsys):
    package = tmp_path / "teacher_eval" / "vuln-agent-eval-student"
    (package / "public" / "val" / "repos" / "repo_val_01" / "src").mkdir(parents=True)
    (package / "public" / "val" / "repos" / "repo_val_01" / "src" / "app.py").write_text(
        "x = 1\n", encoding="utf-8")
    (package / "public" / "val" / "annotations.jsonl").write_text(
        '{"repo_id": "repo_val_01", "vulnerabilities": []}\n', encoding="utf-8")
    (package / "evaluate.py").write_text(
        "def evaluate(annotations, predictions, poc=None):\n"
        "    return {'repos': 1}\n", encoding="utf-8")
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "python-security.yml").write_text("rules: []\n", encoding="utf-8")

    def fake_scan(self):
        return {"status": "completed", "candidates": [{
            "candidate_id": "semgrep-0", "file": "src/app.py", "line": 1,
            "cwe": "CWE-89", "source": "semgrep", "message": "fixture",
        }]}

    monkeypatch.setattr(AuditTools, "run_semgrep", fake_scan)
    monkeypatch.setattr(teacher_diagnostics, "__file__",
                        str(tmp_path / "src" / "audit_agent" / "teacher_diagnostics.py"))
    monkeypatch.setattr(sys, "argv", ["teacher-diagnostics", "--split", "val"])

    teacher_diagnostics.main()
    out = tmp_path / "artifacts" / "teacher_static"
    lines = (out / "val_predictions.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    row = json.loads(lines[0])
    assert row["repo_id"] == "repo_val_01"
    assert row["predictions"][0]["cwe"] == "CWE-89"
    report = json.loads((out / "val_report.json").read_text(encoding="utf-8"))
    assert report["complete"] is True
    assert report["metrics"] == {"repos": 1}
    assert "repo_val_01" in capsys.readouterr().out
