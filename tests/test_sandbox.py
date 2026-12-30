import json

import pytest

from audit_agent.sandbox import (
    DockerSandboxRunner,
    PocExecutionPlan,
    PocObservation,
    SQLiteInjectionOracle,
    UnavailableSandbox,
    sandbox_from_env,
    submission_sandbox,
)
from audit_agent.schemas import Candidate, PocSpec

VULN_SQL = '''import sqlite3

def lookup(conn, name):
    cursor = conn.cursor()
    query = f"SELECT id, name FROM items WHERE name = '{name}'"
    cursor.execute(query)
    return cursor.fetchall()
'''


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    (path / "store.py").write_text(VULN_SQL, encoding="utf-8")
    return path


def _candidate(line=6, cwe="CWE-89"):
    return Candidate(candidate_id="c1", file="store.py", line=line, cwe=cwe,
                     source="semgrep", message="fixture")


def _poc():
    return PocSpec(code="print('x')", expected_effect="fixture")


def _observation(stdout="", *, returncode=0, truncated=False, timed_out=False):
    return PocObservation(returncode=returncode, stdout=stdout, stderr="",
                          stdout_truncated=truncated, stderr_truncated=False,
                          timed_out=timed_out, duration_seconds=0.1)


def _result_line(nonce, **flags):
    payload = {"nonce": nonce, "status": "ok", "function": "lookup", "input_name": "name",
               "control_saw_sentinel": False, "attack_saw_sentinel": True}
    payload.update(flags)
    return SQLiteInjectionOracle._RESULT_PREFIX + json.dumps(payload)


def test_unavailable_sandbox_never_runs_code(tmp_path):
    result = UnavailableSandbox().run(tmp_path, _candidate(), _poc())
    assert result.status == "unavailable"


def test_sqlite_oracle_prepare_rejects_other_cwe(repo):
    assert SQLiteInjectionOracle().prepare(repo, _candidate(cwe="CWE-79"), _poc()) is None


def test_sqlite_oracle_prepare_builds_plan(repo):
    plan = SQLiteInjectionOracle().prepare(repo, _candidate(), _poc())
    assert plan is not None
    assert "cfg = json.loads(" in plan.source
    assert plan.nonce in plan.source


def test_sqlite_oracle_verify_passed(repo):
    oracle = SQLiteInjectionOracle()
    candidate, poc = _candidate(), _poc()
    plan = oracle.prepare(repo, candidate, poc)
    result = oracle.verify(repo, candidate, poc, plan,
                           _observation(_result_line(plan.nonce) + "\n"))
    assert result.status == "passed"
    assert "lookup" in (result.verified_poc or "")


@pytest.mark.parametrize("flags,expected", [
    ({"control_saw_sentinel": True}, "failed"),
    ({"attack_saw_sentinel": False}, "failed"),
    ({"status": "error", "error_type": "OperationalError"}, "inconclusive"),
])
def test_sqlite_oracle_verify_failure_modes(repo, flags, expected):
    oracle = SQLiteInjectionOracle()
    candidate, poc = _candidate(), _poc()
    plan = oracle.prepare(repo, candidate, poc)
    line = _result_line(plan.nonce, **flags)
    assert oracle.verify(repo, candidate, poc, plan, _observation(line)).status == expected


def test_sqlite_oracle_verify_rejects_bad_observations(repo):
    oracle = SQLiteInjectionOracle()
    candidate, poc = _candidate(), _poc()
    plan = oracle.prepare(repo, candidate, poc)
    assert oracle.verify(repo, candidate, poc, plan,
                         _observation(returncode=2)).status == "inconclusive"
    assert oracle.verify(repo, candidate, poc, plan,
                         _observation("", truncated=True)).status == "inconclusive"
    assert oracle.verify(repo, candidate, poc, plan,
                         _observation("not structured\n")).status == "inconclusive"
    assert oracle.verify(repo, candidate, poc, plan,
                         _observation(_result_line("other-nonce"))).status == "inconclusive"


def test_docker_command_is_locked_down(tmp_path):
    runner = DockerSandboxRunner(oracle=None)
    command = runner._command("docker", tmp_path, "name")
    joined = " ".join(command)
    assert "--network=none" in command
    assert "--read-only" in command
    assert "--cap-drop=ALL" in command
    assert "--pull=never" in joined
    assert command[-1] == "-"


def test_docker_run_refuses_bad_targets(tmp_path):
    runner = DockerSandboxRunner(oracle=None)
    assert runner.run(tmp_path / "missing", _candidate(), _poc()).status == "unavailable"
    a_file = tmp_path / "file.txt"
    a_file.write_text("x", encoding="utf-8")
    assert runner.run(a_file, _candidate(), _poc()).status == "unavailable"


def test_docker_run_reports_unavailable_without_docker(repo, monkeypatch):
    runner = DockerSandboxRunner(oracle=None)
    monkeypatch.setattr(runner, "_docker", lambda: None)
    result = runner.run(repo, _candidate(), _poc())
    assert result.status == "unavailable"


def test_docker_run_requires_cached_image(repo, monkeypatch):
    runner = DockerSandboxRunner(oracle=None)
    monkeypatch.setattr(runner, "_docker", lambda: "docker")
    monkeypatch.setattr(runner, "_image_available", lambda docker: False)
    result = runner.run(repo, _candidate(), _poc())
    assert result.status == "unavailable"
    assert "not cached" in result.detail


def test_docker_run_without_oracle_never_claims_passed(repo, monkeypatch):
    runner = DockerSandboxRunner(oracle=None)
    monkeypatch.setattr(runner, "_docker", lambda: "docker")
    monkeypatch.setattr(runner, "_image_available", lambda docker: True)
    monkeypatch.setattr(runner, "_execute",
                        lambda docker, target, source, timeout: _observation("ok", returncode=0))
    result = runner.run(repo, _candidate(), _poc())
    assert result.status == "inconclusive"
    assert "not accepted as proof" in result.detail


def test_docker_run_times_out_inconclusively(repo, monkeypatch):
    runner = DockerSandboxRunner(oracle=None)
    monkeypatch.setattr(runner, "_docker", lambda: "docker")
    monkeypatch.setattr(runner, "_image_available", lambda docker: True)
    monkeypatch.setattr(runner, "_execute",
                        lambda *a: _observation(timed_out=True))
    result = runner.run(repo, _candidate(), _poc())
    assert result.status == "inconclusive"


def test_docker_run_uses_oracle_result(repo, monkeypatch):
    class FixedOracle:
        def prepare(self, repo, candidate, poc):
            return PocExecutionPlan(source="print('harness')", nonce="n1")

        def verify(self, repo, candidate, poc, plan, observation):
            from audit_agent.schemas import VerificationResult
            assert plan.nonce == "n1"
            return VerificationResult(status="passed", detail="fixture oracle")

    runner = DockerSandboxRunner(oracle=FixedOracle())
    monkeypatch.setattr(runner, "_docker", lambda: "docker")
    monkeypatch.setattr(runner, "_image_available", lambda docker: True)
    monkeypatch.setattr(runner, "_execute",
                        lambda docker, target, source, timeout: _observation("ok"))
    result = runner.run(repo, _candidate(), _poc())
    assert result.status == "passed"


def test_sandbox_from_env(monkeypatch):
    monkeypatch.setenv("AUDIT_POC_BACKEND", "unavailable")
    assert isinstance(sandbox_from_env(), UnavailableSandbox)
    monkeypatch.setenv("AUDIT_POC_BACKEND", "docker")
    assert isinstance(sandbox_from_env(), DockerSandboxRunner)
    monkeypatch.setenv("AUDIT_POC_BACKEND", "bogus")
    with pytest.raises(ValueError):
        sandbox_from_env()


def test_submission_sandbox_honours_env(monkeypatch):
    monkeypatch.setenv("AUDIT_POC_BACKEND", "unavailable")
    assert isinstance(submission_sandbox(), UnavailableSandbox)
