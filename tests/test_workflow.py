import json
from pathlib import Path

import pytest

from audit_agent.api import IntegrationRequired, run_audit
from audit_agent.schemas import AuditConfig, Candidate, PocSpec, ReviewDecision, VerificationResult
from audit_agent.sandbox import UnavailableSandbox
from audit_agent.tools import AuditTools
from audit_agent.trace import Budget, BudgetExceeded, TraceWriter


@pytest.fixture
def workspace(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text('def query(db, name):\n    return db.execute(name)\n', encoding="utf-8")
    config = AuditConfig(output_dir=str(tmp_path / "runs"))
    return repo, config


def test_demo_has_real_trace_but_no_verified_claim(workspace):
    repo, config = workspace
    result = run_audit(str(repo), mode="demo", config=config)
    assert result.status == "demo"
    assert result.findings == []
    assert len(result.candidates) == 1
    assert result.reviews[0].verdict == "inconclusive"
    assert result.metrics.tool_calls == 3
    assert result.metrics.total_tokens == 0
    events = [json.loads(row) for row in Path(result.trace_path).read_text(encoding="utf-8").splitlines()]
    assert [row["action"] for row in events if row["event"] == "tool"] == [
        "list_dir", "grep", "read_file"]
    assert {row["phase"] for row in events if row["event"] == "decision"} == {
        "inventory", "scan", "review", "verify", "report"}


def test_missing_model_is_a_failure_with_artifact(workspace, monkeypatch):
    # Isolate the missing-configuration case from local credentials and dotenv.
    monkeypatch.setattr("audit_agent.reviewer.load_dotenv", lambda: None)
    monkeypatch.delenv("ECNU_API_KEY", raising=False)
    repo, config = workspace
    with pytest.raises(IntegrationRequired):
        run_audit(str(repo), config=config)
    path = next(Path(config.output_dir).glob("*/result.json"))
    assert json.loads(path.read_text(encoding="utf-8"))["status"] == "failed"


def test_budget_failure_is_not_a_clean_report(workspace):
    repo, config = workspace
    config.max_tool_calls = 1
    with pytest.raises(BudgetExceeded):
        run_audit(str(repo), mode="demo", config=config)
    path = next(Path(config.output_dir).glob("*/result.json"))
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["status"] == "failed"
    assert data["metrics"]["tool_calls"] == 1


def make_tools(repo, config):
    return AuditTools(repo, config, Budget(config),
                      TraceWriter(Path(config.output_dir) / "trace.jsonl"), UnavailableSandbox())


@pytest.mark.parametrize("path", ["../secret.py", "/etc/passwd", "C:/private.txt", "C:private.txt"])
def test_file_tool_refuses_escape(workspace, path):
    tools = make_tools(*workspace)
    with pytest.raises(ValueError):
        tools.read_file(path)


def test_symlink_escape_is_rejected(workspace):
    repo, config = workspace
    outside = repo.parent / "outside.py"
    outside.write_text("secret = 1", encoding="utf-8")
    try:
        (repo / "link.py").symlink_to(outside)
    except OSError:
        pytest.skip("OS does not allow symlink creation for this user")
    with pytest.raises(ValueError, match="escapes"):
        make_tools(repo, config).read_file("link.py")


def test_unavailable_sandbox_never_executes_code(workspace):
    repo, config = workspace
    marker = repo / "should-not-exist"
    poc = PocSpec(code=f"open({str(marker)!r}, 'w').write('executed')",
                  expected_effect="Marker should remain absent without a real sandbox")
    candidate = Candidate(candidate_id="c1", file="app.py", line=1, cwe="CWE-89",
                          source="fixture", message="Fixture candidate")
    result = make_tools(repo, config).run_poc(candidate, poc)
    assert result.status == "unavailable"
    assert not marker.exists()


def test_output_must_not_modify_target_repository(workspace):
    repo, config = workspace
    config.output_dir = str(repo / "artifacts")
    with pytest.raises(ValueError, match="outside"):
        run_audit(str(repo), mode="demo", config=config)
    assert not (repo / "artifacts").exists()


def make_reviewing_tools(repo, config, monkeypatch=None):
    """Return a run_audit result for one reviewed candidate with a stub sandbox."""

    def fake_scan(self):
        return {"status": "completed", "candidates": [{
            "candidate_id": "c1", "file": "app.py", "line": 2, "cwe": "CWE-89",
            "source": "test-double", "message": "Test candidate",
        }]}

    class TestReviewer:
        def review(self, candidate, tools):
            tools.read_file(candidate.file)
            return ReviewDecision(candidate_id=candidate.candidate_id,
                                  verdict="needs_verification", rationale="Test fixture only",
                                  evidence="Unit-test evidence, not a real vulnerability claim")

    return fake_scan, TestReviewer


def test_reviewed_candidate_is_reported_with_a_runnable_poc(workspace, monkeypatch):
    repo, config = workspace
    fake_scan, TestReviewer = make_reviewing_tools(repo, config)
    monkeypatch.setattr(AuditTools, "run_semgrep", fake_scan)

    class TestSandbox:
        def run(self, repo, candidate, poc):
            return VerificationResult(status="inconclusive", detail="Explicit unit-test double")

    result = run_audit(str(repo), config=config, reviewer=TestReviewer(), sandbox=TestSandbox())
    assert result.status == "completed"
    assert len(result.findings) == 1
    # The teacher entry point executes this string, so it must be valid Python.
    compile(result.findings[0].poc, "<poc>", "exec")
    assert "ORACLE" not in result.findings[0].poc
    assert any("reproduced an isolated effect" in line for line in result.limitations)


def test_passed_verification_is_counted_and_still_completed(workspace, monkeypatch):
    repo, config = workspace
    fake_scan, TestReviewer = make_reviewing_tools(repo, config)
    monkeypatch.setattr(AuditTools, "run_semgrep", fake_scan)

    class TestSandbox:
        def run(self, repo, candidate, poc):
            return VerificationResult(status="passed", detail="Explicit unit-test double")

    result = run_audit(str(repo), config=config, reviewer=TestReviewer(), sandbox=TestSandbox())
    assert result.status == "completed"
    assert len(result.findings) == 1
    assert any("1/1 reported candidates" in line for line in result.limitations)


def test_unavailable_scanner_keeps_the_audit_incomplete(workspace, monkeypatch):
    repo, config = workspace

    def fake_scan(self):
        return {"status": "unavailable", "candidates": [], "detail": "No scanner installed"}

    monkeypatch.setattr(AuditTools, "run_semgrep", fake_scan)

    class TestReviewer:
        def review(self, candidate, tools):  # pragma: no cover - no candidates
            raise AssertionError("no candidate should be reviewed")

    result = run_audit(str(repo), config=config, reviewer=TestReviewer(), sandbox=UnavailableSandbox())
    assert result.status == "incomplete"
    assert result.findings == []
    assert any("scanner unavailable" in line.lower() for line in result.limitations)
