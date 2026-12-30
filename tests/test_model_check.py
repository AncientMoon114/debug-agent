import json
from types import SimpleNamespace

from audit_agent import model_check


def test_model_check_success(monkeypatch, capsys):
    def fake_create(**kwargs):
        return SimpleNamespace(
            usage=SimpleNamespace(prompt_tokens=5, completion_tokens=2),
            choices=[SimpleNamespace(message=SimpleNamespace(content="模型连接正常"))],
        )

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create)))
    reviewer = SimpleNamespace(client=client, model="ecnu-max")
    monkeypatch.setattr(model_check.ECNUReviewer, "from_env",
                        classmethod(lambda cls: reviewer))
    assert model_check.main() == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["reply"] == "模型连接正常"


def test_model_check_failure_is_reported_without_leaking_details(monkeypatch, capsys):
    def boom(cls):
        raise RuntimeError("secret-token-value should not be printed")

    monkeypatch.setattr(model_check.ECNUReviewer, "from_env", classmethod(boom))
    assert model_check.main() == 1
    captured = capsys.readouterr()
    assert "secret-token-value" not in captured.err + captured.out
    assert json.loads(captured.err)["ok"] is False
