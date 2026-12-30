import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from audit_agent import benchmark as benchmark_module
from audit_agent.benchmark import BenchmarkError, run_semgrep_benchmark

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "evaluation" / "mini_benchmark" / "ground_truth.json"
RULES = ROOT / "rules" / "python-security.yml"


def _fake_semgrep(stdout: dict, returncode: int = 0, stderr: str = ""):
    return SimpleNamespace(returncode=returncode, stdout=json.dumps(stdout), stderr=stderr)


def test_benchmark_reports_static_baseline_with_empty_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(
        benchmark_module.subprocess, "run",
        lambda *a, **k: _fake_semgrep({"results": [], "errors": []}),
    )
    report = run_semgrep_benchmark(
        manifest_path=MANIFEST, rules_path=RULES,
        output_path=tmp_path / "report.json", semgrep_executable=sys.executable,
    )
    assert report["status"] == "completed"
    assert report["scope"] == "semgrep_static_baseline_only"
    assert report["metrics"]["repo_count"] == 28
    assert report["metrics"]["completed_runs"] == 28
    assert report["metrics"]["prediction_count"] == 0
    assert report["metrics"]["poc_validity_rate"] is None
    assert (tmp_path / "report.json").is_file()


def test_benchmark_without_semgrep_marks_every_case_failed(tmp_path, monkeypatch):
    monkeypatch.setattr(benchmark_module, "find_semgrep_executable", lambda **k: None)
    report = run_semgrep_benchmark(
        manifest_path=MANIFEST, rules_path=RULES, output_path=tmp_path / "report.json",
    )
    assert report["status"] == "failed"
    assert report["metrics"]["failed_runs"] == 28


def test_benchmark_handles_invalid_semgrep_json(tmp_path, monkeypatch):
    monkeypatch.setattr(
        benchmark_module.subprocess, "run",
        lambda *a, **k: SimpleNamespace(returncode=0, stdout="not-json", stderr=""),
    )
    report = run_semgrep_benchmark(
        manifest_path=MANIFEST, rules_path=RULES,
        output_path=tmp_path / "report.json", semgrep_executable=sys.executable,
    )
    assert report["status"] == "failed"
    assert "not-json" not in report["cases"][0]["errors"][0]  # message stays bounded


def test_benchmark_rejects_invalid_arguments(tmp_path):
    with pytest.raises(BenchmarkError):
        run_semgrep_benchmark(manifest_path=MANIFEST, rules_path=RULES,
                              output_path=tmp_path / "r.json", timeout_seconds=0)
    with pytest.raises(BenchmarkError):
        run_semgrep_benchmark(manifest_path=MANIFEST, rules_path=tmp_path / "missing.yml",
                              output_path=tmp_path / "r.json")


def test_benchmark_rejects_output_inside_target_repo(tmp_path):
    target = ROOT / "examples" / "mini_benchmark" / "cases" / "case_01"
    with pytest.raises(BenchmarkError):
        run_semgrep_benchmark(manifest_path=MANIFEST, rules_path=RULES,
                              output_path=target / "report.json")


def test_parse_results_maps_semgrep_json(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    data = {"results": [{
        "path": str(repo / "app.py"), "start": {"line": 1}, "end": {"line": 1},
        "check_id": "rules.python-sql-tainted-input",
        "extra": {"message": "demo", "metadata": {"cwe": ["CWE-89"]}},
    }], "errors": []}
    predictions, collapsed = benchmark_module._parse_results(data, repo, repo)
    assert collapsed == 0
    assert predictions == [{
        "file": "app.py", "line": 1, "cwe": "CWE-89",
        "verification_status": "unavailable", "rule_id": "rules.python-sql-tainted-input",
        "message": "demo",
    }]


def test_parse_results_rejects_malformed_documents(tmp_path):
    with pytest.raises(BenchmarkError):
        benchmark_module._parse_results([], tmp_path, tmp_path)
    with pytest.raises(BenchmarkError):
        benchmark_module._parse_results({"results": "x"}, tmp_path, tmp_path)
    with pytest.raises(BenchmarkError):
        benchmark_module._parse_results({"results": [{"start": {"line": 0}}]}, tmp_path, tmp_path)


def test_finding_cwe_falls_back_to_rule_id():
    assert benchmark_module._finding_cwe({"check_id": "x.python-sql-fstring-candidate"}) == "CWE-89"
    assert benchmark_module._finding_cwe({"check_id": "x.unknown"}) == ""


def test_main_returns_zero_for_completed_report(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["audit-agent-benchmark"])
    monkeypatch.setattr(benchmark_module, "run_semgrep_benchmark",
                        lambda **kwargs: {"status": "completed"})
    assert benchmark_module.main() == 0
    assert json.loads(capsys.readouterr().out)["status"] == "completed"


def test_main_returns_one_on_exception(monkeypatch, capsys):
    def boom(**kwargs):
        raise RuntimeError("broken")

    monkeypatch.setattr(sys, "argv", ["audit-agent-benchmark"])
    monkeypatch.setattr(benchmark_module, "run_semgrep_benchmark", boom)
    assert benchmark_module.main() == 1
    assert json.loads(capsys.readouterr().err)["status"] == "failed"
