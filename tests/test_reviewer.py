import json

import httpx
import pytest
from openai import APITimeoutError

from audit_agent.reviewer import ECNUReviewer
from audit_agent.sandbox import UnavailableSandbox
from audit_agent.schemas import AuditConfig, Candidate
from audit_agent.tools import AuditTools
from audit_agent.trace import Budget, TraceWriter


class _Usage:
    def __init__(self, prompt_tokens=12, completion_tokens=8):
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens


def _response(content: str):
    from types import SimpleNamespace
    return SimpleNamespace(usage=_Usage(),
                           choices=[SimpleNamespace(message=SimpleNamespace(content=content))])


def _tools(tmp_path, text="def lookup(conn, name):\n    return execute(name)\n"):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(text, encoding="utf-8")
    config = AuditConfig(output_dir=str(tmp_path / "runs"),
                         rules_path=str(tmp_path / "unused.yml"))
    return AuditTools(repo, config, Budget(config),
                      TraceWriter(tmp_path / "trace.jsonl"), UnavailableSandbox())


def _candidate(line=2, cwe="CWE-89"):
    return Candidate(candidate_id="semgrep-0", file="app.py", line=line, cwe=cwe,
                     source="semgrep", message="fixture candidate")


def test_constructor_validates_configuration():
    with pytest.raises(ValueError):
        ECNUReviewer(api_key=" ")
    with pytest.raises(ValueError):
        ECNUReviewer(api_key="k", base_url="http://insecure")
    with pytest.raises(ValueError):
        ECNUReviewer(api_key="k", model=" ")


def test_from_env_requires_key(monkeypatch):
    monkeypatch.setattr("audit_agent.reviewer.load_dotenv", lambda: None)
    monkeypatch.delenv("ECNU_API_KEY", raising=False)
    with pytest.raises(RuntimeError):
        ECNUReviewer.from_env()


def test_review_accepts_valid_model_json(tmp_path, monkeypatch):
    reviewer = ECNUReviewer(api_key="k", attempts=1)
    tools = _tools(tmp_path)
    candidate = _candidate()
    content = json.dumps({
        "candidate_id": "semgrep-0", "verdict": "needs_verification",
        "rationale": "fixture", "evidence": "fixture evidence", "severity": "high",
    })
    calls = {}

    def fake_create(**kwargs):
        calls["kwargs"] = kwargs
        return _response(content)

    monkeypatch.setattr(reviewer.client.chat.completions, "create", fake_create)
    decision = reviewer.review(candidate, tools)
    assert decision.verdict == "needs_verification"
    assert "kwargs" in calls
    assert tools.budget.snapshot().total_tokens == 20


def test_review_rejects_mismatched_candidate_id(tmp_path, monkeypatch):
    reviewer = ECNUReviewer(api_key="k", attempts=1)
    tools = _tools(tmp_path)
    content = json.dumps({
        "candidate_id": "other", "verdict": "rejected",
        "rationale": "fixture", "evidence": "fixture evidence", "severity": "low",
    })
    monkeypatch.setattr(reviewer.client.chat.completions, "create",
                        lambda **kwargs: _response(content))
    with pytest.raises(RuntimeError, match="invalid review response"):
        reviewer.review(_candidate(), tools)


def test_review_retries_timeouts_then_raises(tmp_path, monkeypatch):
    reviewer = ECNUReviewer(api_key="k", attempts=2)
    tools = _tools(tmp_path)

    def always_timeout(**kwargs):
        raise APITimeoutError(request=httpx.Request("POST", "https://example.invalid/chat"))

    monkeypatch.setattr(reviewer.client.chat.completions, "create", always_timeout)
    monkeypatch.setattr("audit_agent.reviewer.time.sleep", lambda *_: None)
    with pytest.raises(RuntimeError, match="failed after 2 attempts"):
        reviewer.review(_candidate(), tools)


def test_excerpt_reads_whole_small_file(tmp_path):
    reviewer = ECNUReviewer(api_key="k")
    tools = _tools(tmp_path)
    source, truncated = reviewer._excerpt(tools, _candidate())
    assert "1: def lookup" in source
    assert truncated is False
