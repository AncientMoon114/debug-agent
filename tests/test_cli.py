import json
import sys

from audit_agent import cli


def test_cli_demo_exits_zero(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def handler():\n    return execute('x')\n", encoding="utf-8")
    out = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", ["audit-agent", str(repo), "--mode", "demo",
                                      "--output-dir", str(out)])
    assert cli.main() == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "demo"
    assert payload["mode"] == "demo"


def test_cli_reports_failure_for_missing_repo(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["audit-agent", str(tmp_path / "missing"),
                                      "--mode", "demo", "--output-dir", str(tmp_path / "out")])
    assert cli.main() == 1
    payload = json.loads(capsys.readouterr().err)
    assert payload["status"] == "failed"
