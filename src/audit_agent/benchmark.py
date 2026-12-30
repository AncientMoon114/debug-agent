"""Batch Semgrep-only evaluation for repository benchmark manifests.

This runner does not call an LLM and does not execute repository code or PoCs.
It scores static candidates against labels kept outside the target repositories.
It is a rule-baseline diagnostic, not a complete Agent benchmark score.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from audit_agent.evaluation import evaluate_cases
from audit_agent.semgrep_utils import find_semgrep_executable, group_overlapping_findings


PROJECT_ROOT = Path(__file__).resolve().parents[2]
_CWE_RE = re.compile(r"CWE-[1-9][0-9]*")
_RULE_CWE = {
    "python-sql-fstring-candidate": "CWE-89",
    "python-sql-tainted-input": "CWE-89",
    "python-command-injection-tainted-input": "CWE-78",
    "python-path-traversal-tainted-input": "CWE-22",
    "python-unsafe-deserialization": "CWE-502",
    "python-hardcoded-secret-candidate": "CWE-798",
    "python-ssrf-tainted-input": "CWE-918",
    "python-xss-unescaped-output": "CWE-79",
}


class BenchmarkError(ValueError):
    """Invalid benchmark inputs or unsupported Semgrep output."""


def _resolve_case(root: Path, raw_path: Any, case_index: int) -> Path:
    if not isinstance(raw_path, str) or not raw_path:
        raise BenchmarkError(f"cases[{case_index}].repo_path must be a non-empty string")
    relative = Path(raw_path)
    if relative.is_absolute() or ".." in relative.parts:
        raise BenchmarkError(f"cases[{case_index}].repo_path must stay under the project root")
    try:
        target = (root / relative).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise BenchmarkError(f"cases[{case_index}] repository path does not exist") from exc
    if not target.is_dir() or not target.is_relative_to(root):
        raise BenchmarkError(f"cases[{case_index}] repository path must be a directory inside the project")
    return target


def _load_manifest(path: Path, root: Path) -> tuple[list[dict[str, Any]], Path]:
    try:
        manifest_path = path.resolve(strict=True)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BenchmarkError(f"Could not read benchmark manifest: {type(exc).__name__}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("cases"), list):
        raise BenchmarkError("Manifest must be a JSON object with a cases array")
    if manifest.get("version") != 1:
        raise BenchmarkError("Only benchmark manifest version 1 is supported")
    if (isinstance(manifest.get("line_tolerance"), bool)
            or not isinstance(manifest.get("line_tolerance"), int)
            or manifest["line_tolerance"] < 0):
        raise BenchmarkError("Manifest line_tolerance must be a non-negative integer")

    cases = []
    ids: set[str] = set()
    targets: set[Path] = set()
    for index, item in enumerate(manifest["cases"]):
        if not isinstance(item, dict):
            raise BenchmarkError(f"cases[{index}] must be an object")
        repo_id = item.get("repo_id")
        if not isinstance(repo_id, str) or not repo_id.strip() or repo_id in ids:
            raise BenchmarkError(f"cases[{index}].repo_id must be unique and non-empty")
        ids.add(repo_id)
        label = item.get("class")
        if not isinstance(label, str) or label not in {"vulnerable", "safe_near_miss"}:
            raise BenchmarkError(f"cases[{index}].class must be vulnerable or safe_near_miss")
        family = item.get("family")
        if not isinstance(family, str) or not _CWE_RE.fullmatch(family):
            raise BenchmarkError(f"cases[{index}].family must be a CWE identifier")
        ground_truth = item.get("ground_truth")
        if not isinstance(ground_truth, list):
            raise BenchmarkError(f"cases[{index}].ground_truth must be an array")
        if (label == "vulnerable") != bool(ground_truth):
            raise BenchmarkError(f"cases[{index}] class and ground_truth disagree")
        if any(not isinstance(finding, dict) or finding.get("cwe") != family
               for finding in ground_truth):
            raise BenchmarkError(f"cases[{index}] ground-truth CWE must match its family")
        target = _resolve_case(root, item.get("repo_path"), index)
        if target in targets:
            raise BenchmarkError(f"cases[{index}] duplicates another target directory")
        targets.add(target)
        if manifest_path.is_relative_to(target):
            raise BenchmarkError("Ground-truth manifest must stay outside all target repositories")
        cases.append({
            "repo_id": repo_id,
            "repo_path": target,
            "family": family,
            "class": label,
            "ground_truth": ground_truth,
        })
    if not cases:
        raise BenchmarkError("Manifest contains no cases")
    try:
        evaluate_cases([
            {"repo_id": case["repo_id"], "status": "completed",
             "ground_truth": case["ground_truth"], "predictions": []}
            for case in cases
        ], line_tolerance=manifest["line_tolerance"])
    except ValueError as exc:
        raise BenchmarkError(f"Manifest ground-truth labels are invalid: {exc}") from exc
    return cases, manifest_path


def _relative_finding_path(raw_path: Any, repo: Path, cwd: Path) -> str:
    if not isinstance(raw_path, str) or not raw_path:
        raise BenchmarkError("Semgrep result has no path")
    given = Path(raw_path)
    candidates = [given] if given.is_absolute() else [cwd / given, repo / given]
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
            if resolved.is_relative_to(repo) and resolved.is_file():
                return resolved.relative_to(repo).as_posix()
        except (OSError, RuntimeError):
            continue
    raise BenchmarkError("Semgrep result path escaped or could not be resolved inside its case")


def _finding_cwe(result: dict[str, Any]) -> str:
    extra = result.get("extra", {})
    metadata = extra.get("metadata", {}) if isinstance(extra, dict) else {}
    raw = metadata.get("cwe") if isinstance(metadata, dict) else None
    values = raw if isinstance(raw, list) else [raw]
    for value in values:
        if isinstance(value, str):
            match = _CWE_RE.search(value)
            if match:
                return match.group(0)
    check_id = result.get("check_id")
    if isinstance(check_id, str):
        return _RULE_CWE.get(check_id.rsplit(".", 1)[-1], "")
    return ""


def _parse_results(data: dict[str, Any], repo: Path,
                   cwd: Path) -> tuple[list[dict[str, Any]], int]:
    if not isinstance(data, dict):
        raise BenchmarkError("Semgrep JSON document must be an object")
    if not isinstance(data.get("errors", []), list):
        raise BenchmarkError("Semgrep JSON errors must be an array")
    raw_results = data.get("results", [])
    if not isinstance(raw_results, list):
        raise BenchmarkError("Semgrep JSON results must be an array")
    records = []
    for index, result in enumerate(raw_results):
        if not isinstance(result, dict):
            raise BenchmarkError(f"Semgrep result {index} is not an object")
        start = result.get("start")
        if not isinstance(start, dict):
            raise BenchmarkError(f"Semgrep result {index} has no source start")
        line = start.get("line")
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            raise BenchmarkError(f"Semgrep result {index} has an invalid line number")
        end = result.get("end", start)
        if not isinstance(end, dict):
            raise BenchmarkError(f"Semgrep result {index} has no source end")
        end_line = end.get("line")
        if (isinstance(end_line, bool) or not isinstance(end_line, int)
                or end_line < line):
            raise BenchmarkError(f"Semgrep result {index} has an invalid source span")
        cwe = _finding_cwe(result)
        if not cwe:
            raise BenchmarkError(f"Semgrep result {index} has no CWE metadata")
        extra = result.get("extra", {})
        records.append({
            "file": _relative_finding_path(result.get("path"), repo, cwd),
            "line": line,
            "cwe": cwe,
            # Semgrep candidates alone are not independent PoC verification.
            "verification_status": "unavailable",
            "rule_id": result.get("check_id"),
            "message": extra.get("message", "") if isinstance(extra, dict) else "",
            "_span_start": line,
            "_span_end": end_line,
        })
    groups = group_overlapping_findings(records)
    predictions = []
    for group in groups:
        representative = group[0]
        prediction = {key: value for key, value in representative.items()
                      if not key.startswith("_")}
        corroborating_rules = list(dict.fromkeys(
            str(record["rule_id"]) for record in group[1:] if record.get("rule_id")
        ))
        if corroborating_rules:
            prediction["corroborating_rule_ids"] = corroborating_rules
        predictions.append(prediction)
    duplicates_collapsed = sum(len(group) - 1 for group in groups)
    return predictions, duplicates_collapsed


def run_semgrep_benchmark(*, manifest_path: Path, rules_path: Path,
                          output_path: Path | None = None, timeout_seconds: int = 120,
                          semgrep_executable: str | None = None) -> dict[str, Any]:
    """Run one local Semgrep scan per case and write a labels-based baseline report."""
    root = PROJECT_ROOT.resolve(strict=True)
    cases, resolved_manifest = _load_manifest(manifest_path, root)
    try:
        rules = rules_path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise BenchmarkError("Semgrep rules file does not exist") from exc
    if not rules.is_file():
        raise BenchmarkError("Semgrep rules path must be a file")
    if (isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int)
            or timeout_seconds < 1):
        raise BenchmarkError("timeout_seconds must be a positive integer")

    output = output_path or (
        root / "artifacts" / "evaluations" /
        f"semgrep-mini-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}.json"
    )
    output = output.resolve()
    if any(output.is_relative_to(case["repo_path"]) for case in cases):
        raise BenchmarkError("Evaluation report must be written outside target repositories")
    if output in {resolved_manifest, rules}:
        raise BenchmarkError("Evaluation report must not overwrite the manifest or Semgrep rules")

    executable = find_semgrep_executable(
        explicit=semgrep_executable, project_root=PROJECT_ROOT,
    )
    score_cases = []
    run_details = []
    for case in cases:
        target = case["repo_path"]
        started = time.perf_counter()
        predictions: list[dict[str, Any]] = []
        errors: list[str] = []
        raw_candidate_count = 0
        duplicates_collapsed = 0
        status = "completed"
        if executable is None:
            status = "failed"
            errors.append("Semgrep executable not found")
        else:
            command = [
                executable, "scan", "--config", str(rules), "--json",
                "--metrics=off", "--disable-version-check", str(target),
            ]
            try:
                completed = subprocess.run(
                    command, cwd=root, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=timeout_seconds,
                    check=False,
                )
                if completed.stdout.strip():
                    try:
                        data = json.loads(completed.stdout)
                        raw_results = data.get("results", []) if isinstance(data, dict) else []
                        raw_candidate_count = len(raw_results) if isinstance(raw_results, list) else 0
                        predictions, duplicates_collapsed = _parse_results(data, target, root)
                        raw_errors = data.get("errors", [])
                        if raw_errors:
                            status = "incomplete"
                            errors.extend(str(item)[:1000] for item in raw_errors[:10])
                    except (json.JSONDecodeError, BenchmarkError) as exc:
                        status = "failed"
                        errors.append(f"Could not parse Semgrep output: {type(exc).__name__}: {exc}")
                else:
                    status = "failed"
                    errors.append("Semgrep produced no JSON output")
                if completed.returncode != 0 and status == "completed":
                    status = "failed"
                    errors.append(f"Semgrep exited with code {completed.returncode}")
                if completed.stderr.strip() and completed.returncode != 0:
                    errors.append(completed.stderr[-2000:])
            except subprocess.TimeoutExpired:
                status = "failed"
                errors.append(f"Semgrep exceeded {timeout_seconds}s")
            except OSError as exc:
                status = "failed"
                errors.append(f"Could not start Semgrep: {type(exc).__name__}")

        duration = round(time.perf_counter() - started, 4)
        score_cases.append({
            "repo_id": case["repo_id"],
            "status": status,
            "ground_truth": case["ground_truth"],
            "predictions": predictions,
            "metrics": {"tool_calls": 1, "total_tokens": 0, "duration_seconds": duration},
        })
        run_details.append({
            "repo_id": case["repo_id"],
            "repo_path": case["repo_path"].relative_to(root).as_posix(),
            "family": case["family"],
            "class": case["class"],
            "status": status,
            "raw_candidate_count": raw_candidate_count,
            "candidate_count": len(predictions),
            "duplicates_collapsed": duplicates_collapsed,
            "predictions": predictions,
            "errors": errors,
            "metrics": score_cases[-1]["metrics"],
        })

    metrics = evaluate_cases(score_cases, line_tolerance=_read_tolerance(resolved_manifest))
    # A static-only run never submits or verifies PoCs; represent this as not
    # measured instead of reporting a misleading 0% PoC effectiveness.
    metrics["poc_validity_rate"] = None
    metrics["poc_verification_basis"] = "not_evaluated_semgrep_only"
    statuses = [case["status"] for case in score_cases]
    overall_status = (
        "completed" if all(status == "completed" for status in statuses)
        else "failed" if all(status == "failed" for status in statuses)
        else "incomplete"
    )
    report = {
        "status": overall_status,
        "scope": "semgrep_static_baseline_only",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "manifest_path": (
            resolved_manifest.relative_to(root).as_posix()
            if resolved_manifest.is_relative_to(root) else str(resolved_manifest)
        ),
        "rules_path": rules.relative_to(root).as_posix() if rules.is_relative_to(root) else str(rules),
        "poc_measurement": "not_run",
        "raw_candidate_count": sum(item["raw_candidate_count"] for item in run_details),
        "deduplicated_candidate_count": sum(item["candidate_count"] for item in run_details),
        "duplicates_collapsed": sum(item["duplicates_collapsed"] for item in run_details),
        "notes": [
            "No LLM review or PoC execution occurred.",
            "This static baseline does not represent full Agent performance.",
            "Overlapping Semgrep spans with the same file and CWE are merged before scoring; raw counts remain available.",
        ],
        "metrics": metrics,
        "cases": run_details,
        "report_path": str(output),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run a Semgrep-only static baseline against the mini benchmark labels."
    )
    parser.add_argument(
        "--manifest", type=Path,
        default=PROJECT_ROOT / "evaluation" / "mini_benchmark" / "ground_truth.json",
    )
    parser.add_argument("--rules", type=Path, default=PROJECT_ROOT / "rules" / "python-security.yml")
    parser.add_argument("--output", type=Path, help="Report JSON path; defaults under artifacts/evaluations")
    parser.add_argument("--timeout", type=int, default=120, help="Per-repository scan timeout in seconds")
    parser.add_argument("--semgrep", help="Explicit Semgrep executable path, if it is not on PATH")
    args = parser.parse_args()
    try:
        report = run_semgrep_benchmark(
            manifest_path=args.manifest,
            rules_path=args.rules,
            output_path=args.output,
            timeout_seconds=args.timeout,
            semgrep_executable=args.semgrep,
        )
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": type(exc).__name__, "detail": str(exc)},
                         ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["status"] == "completed" else 2


def _read_tolerance(manifest_path: Path) -> int:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    return manifest["line_tolerance"]


if __name__ == "__main__":
    raise SystemExit(main())
