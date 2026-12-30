import json
from types import SimpleNamespace

import pytest

from audit_agent import tools as tools_module
from audit_agent.sandbox import UnavailableSandbox
from audit_agent.schemas import AuditConfig, Candidate, PocSpec, VerificationResult
from audit_agent.tools import AuditTools
from audit_agent.trace import Budget, TraceWriter


@pytest.fixture
def setup(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def query(conn, name):\n"
        "    return conn.execute(f\"SELECT * FROM t WHERE n='{name}'\")\n",
        encoding="utf-8",
    )
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n", encoding="utf-8")
    config = AuditConfig(output_dir=str(tmp_path / "out"), rules_path=str(rules))
    tools = AuditTools(repo, config, Budget(config),
                       TraceWriter(tmp_path / "trace.jsonl"), UnavailableSandbox())
    return repo, config, rules, tools


def test_file_tools_are_bounded(setup):
    repo, _, _, tools = setup
    assert tools.list_dir() == ["app.py"]
    assert tools.grep("execute")[0]["line"] == 2
    assert tools.read_file("app.py")["total_lines"] == 2
    with pytest.raises(ValueError):
        tools.read_file("app.py", 2, 1)
    with pytest.raises(ValueError):
        tools.grep("")


def test_run_semgrep_builds_candidates(setup, monkeypatch):
    repo, _, rules, tools = setup
    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        payload = {"results": [{
            "path": str(repo / "app.py"), "start": {"line": 2}, "end": {"line": 2},
            "extra": {"message": "SQL candidate", "metadata": {"cwe": "CWE-89"}},
        }], "errors": []}
        return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr(tools_module, "find_semgrep_executable", lambda **k: "semgrep-cli")
    monkeypatch.setattr(tools_module.subprocess, "run", fake_run)
    scan = tools.run_semgrep()
    assert scan["status"] == "completed"
    assert scan["candidates"][0]["candidate_id"] == "semgrep-0"
    assert scan["candidates"][0]["cwe"] == "CWE-89"
    assert "--no-git-ignore" in captured["argv"]


def test_run_semgrep_reports_unavailable(setup, monkeypatch):
    _, _, _, tools = setup
    monkeypatch.setattr(tools_module, "find_semgrep_executable", lambda **k: None)
    scan = tools.run_semgrep()
    assert scan["status"] == "unavailable"
    assert scan["candidates"] == []


def test_run_poc_delegates_to_injected_sandbox(setup):
    repo, _, _, _ = setup

    class StubSandbox:
        def run(self, repo, candidate, poc):
            assert poc.code == "print('x')"
            return VerificationResult(status="inconclusive", detail="stub")

    config = AuditConfig(output_dir=str(repo.parent / "out"))
    tools = AuditTools(repo, config, Budget(config),
                       TraceWriter(repo.parent / "trace.jsonl"), StubSandbox())
    candidate = Candidate(candidate_id="c1", file="app.py", line=2, cwe="CWE-89",
                          source="fixture", message="fixture")
    result = tools.run_poc(candidate, PocSpec(code="print('x')", expected_effect="fixture"))
    assert result.status == "inconclusive"
