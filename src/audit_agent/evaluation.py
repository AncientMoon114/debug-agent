"""Offline, dependency-free metrics for the course benchmark.

This module never reads repositories, executes a PoC, or trusts a model to
decide whether two findings match. ``verification_status`` is only a reported
claim: an independent replay runner must supply trusted verification results
before this metric can be used as the official PoC score.
"""

from __future__ import annotations

import math
import re
from collections import deque
from typing import Any


_CWE = re.compile(r"CWE-[1-9][0-9]*\Z")
_DRIVE = re.compile(r"^[A-Za-z]:")
_VERIFICATION_STATUSES = {"passed", "failed", "inconclusive", "unavailable"}
_METRICS = ("tool_calls", "total_tokens", "duration_seconds")


def _validate_finding(finding: Any, label: str, *, prediction: bool) -> None:
    if not isinstance(finding, dict):
        raise ValueError(f"{label} must be a dictionary")
    path = finding.get("file")
    if (
        not isinstance(path, str)
        or not path
        or "\\" in path
        or _DRIVE.match(path)
        or any(ord(char) < 32 for char in path)
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        raise ValueError(f"{label}.file must be a normalized repository-relative POSIX path")
    line = finding.get("line")
    if isinstance(line, bool) or not isinstance(line, int) or line < 1:
        raise ValueError(f"{label}.line must be a positive integer")
    cwe = finding.get("cwe")
    if not isinstance(cwe, str) or not _CWE.fullmatch(cwe):
        raise ValueError(f"{label}.cwe must use the form CWE-89")
    if prediction:
        verification = finding.get("verification_status", "unavailable")
        if not isinstance(verification, str) or verification not in _VERIFICATION_STATUSES:
            raise ValueError(f"{label}.verification_status is not supported")


def _validate_cases(cases: Any, line_tolerance: Any) -> None:
    if (
        isinstance(line_tolerance, bool)
        or not isinstance(line_tolerance, int)
        or line_tolerance < 0
    ):
        raise ValueError("line_tolerance must be a non-negative integer")
    if not isinstance(cases, list):
        raise ValueError("cases must be a list")

    seen_ids: set[str] = set()
    for index, case in enumerate(cases):
        label = f"cases[{index}]"
        if not isinstance(case, dict):
            raise ValueError(f"{label} must be a dictionary")
        repo_id = case.get("repo_id")
        if not isinstance(repo_id, str) or not repo_id.strip():
            raise ValueError(f"{label}.repo_id must be a non-empty string")
        if repo_id in seen_ids:
            raise ValueError(f"duplicate repo_id: {repo_id}")
        seen_ids.add(repo_id)

        status = case.get("status")
        if status == "demo":
            raise ValueError("demo runs cannot be scored as benchmark results")
        if status not in ("completed", "failed", "incomplete"):
            raise ValueError(f"{label}.status must be completed, failed, or incomplete")
        for key in ("ground_truth", "predictions"):
            findings = case.get(key)
            if not isinstance(findings, list):
                raise ValueError(f"{label}.{key} must be a list")
            for finding_index, finding in enumerate(findings):
                _validate_finding(
                    finding,
                    f"{label}.{key}[{finding_index}]",
                    prediction=key == "predictions",
                )

        metrics = case.get("metrics", {})
        if not isinstance(metrics, dict):
            raise ValueError(f"{label}.metrics must be a dictionary")
        for key in _METRICS:
            if key not in metrics:
                continue
            value = metrics[key]
            expected_types = (int, float) if key == "duration_seconds" else (int,)
            if (
                isinstance(value, bool)
                or not isinstance(value, expected_types)
                or value < 0
                or (isinstance(value, float) and not math.isfinite(value))
            ):
                raise ValueError(f"{label}.metrics.{key} must be a non-negative finite number"
                                 + ("" if key == "duration_seconds" else " (integer)"))


def _maximum_matches(
    predictions: list[dict], ground_truth: list[dict], line_tolerance: int
) -> list[dict[str, int]]:
    """Find maximum one-to-one matching with iterative augmenting paths.

    A greedy nearest/first match can undercount true positives when line
    tolerance windows overlap. Neither ordering nor duplicate predictions
    should inflate the number of true positives.
    """
    adjacency = [
        [
            gold_index
            for gold_index, gold in enumerate(ground_truth)
            if prediction["file"] == gold["file"]
            and prediction["cwe"] == gold["cwe"]
            and abs(prediction["line"] - gold["line"]) <= line_tolerance
        ]
        for prediction in predictions
    ]
    gold_to_prediction: dict[int, int] = {}
    prediction_to_gold: dict[int, int] = {}

    for start in range(len(predictions)):
        queue = deque([start])
        visited_predictions = {start}
        predecessor: dict[int, int] = {}
        free_gold: int | None = None
        while queue and free_gold is None:
            prediction_index = queue.popleft()
            for gold_index in adjacency[prediction_index]:
                if gold_index in predecessor:
                    continue
                predecessor[gold_index] = prediction_index
                if gold_index not in gold_to_prediction:
                    free_gold = gold_index
                    break
                previous_prediction = gold_to_prediction[gold_index]
                if previous_prediction not in visited_predictions:
                    visited_predictions.add(previous_prediction)
                    queue.append(previous_prediction)

        while free_gold is not None:
            prediction_index = predecessor[free_gold]
            previous_gold = prediction_to_gold.get(prediction_index)
            gold_to_prediction[free_gold] = prediction_index
            prediction_to_gold[prediction_index] = free_gold
            free_gold = previous_gold

    return [
        {"prediction_index": prediction_index, "ground_truth_index": gold_index}
        for prediction_index, gold_index in sorted(prediction_to_gold.items())
    ]


def evaluate_cases(cases: list[dict], line_tolerance: int = 3) -> dict:
    """Evaluate completed/failed/incomplete runs without hiding missing results.

    Each case needs repo_id, status, ground_truth and predictions. Metrics is
    optional; omitted values are excluded from means, with coverage reported.
    A failed or incomplete run earns no true positives, its gold findings count
    as false negatives, and any retained predictions count as false positives.
    failed_runs counts both statuses; error_runs and incomplete_runs distinguish
    them. Demo runs are rejected. Undefined precision/recall/F1 are 0.0;
    undefined clean-repository and PoC rates are represented as None.

    Duplicate predictions are not discarded: only one may match each gold
    finding. Severity and evidence text do not participate in matching.
    """
    _validate_cases(cases, line_tolerance)
    tp = fp = fn = clean_repos = clean_false_positive_repos = failed_runs = 0
    incomplete_runs = error_runs = 0
    reported_poc_passes = prediction_count = 0
    observed_metrics: dict[str, list[int | float]] = {key: [] for key in _METRICS}
    per_repo = []

    for case in cases:
        gold = case["ground_truth"]
        predictions = case["predictions"]
        failed = case["status"] in ("failed", "incomplete")
        failed_runs += int(failed)
        incomplete_runs += int(case["status"] == "incomplete")
        error_runs += int(case["status"] == "failed")
        matches = [] if failed else _maximum_matches(predictions, gold, line_tolerance)
        case_tp = len(matches)
        case_fp = len(predictions) - case_tp
        case_fn = len(gold) - case_tp
        tp += case_tp
        fp += case_fp
        fn += case_fn
        prediction_count += len(predictions)
        case_poc_passes = (
            0 if failed else sum(p.get("verification_status") == "passed" for p in predictions)
        )
        reported_poc_passes += case_poc_passes
        clean = not gold
        clean_repos += int(clean)
        clean_false_positive_repos += int(clean and bool(predictions))
        for key in _METRICS:
            if key in case.get("metrics", {}):
                observed_metrics[key].append(case["metrics"][key])
        per_repo.append({
            "repo_id": case["repo_id"],
            "status": case["status"],
            "is_clean": clean,
            "tp": case_tp,
            "fp": case_fp,
            "fn": case_fn,
            "prediction_count": len(predictions),
            "reported_poc_passes": case_poc_passes,
            "matches": matches,
        })

    return {
        "repo_count": len(cases),
        "completed_runs": len(cases) - failed_runs,
        "failed_runs": failed_runs,
        "incomplete_runs": incomplete_runs,
        "error_runs": error_runs,
        "line_tolerance": line_tolerance,
        "ground_truth_count": tp + fn,
        "prediction_count": prediction_count,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0,
        "clean_repo_count": clean_repos,
        "clean_false_positive_repo_count": clean_false_positive_repos,
        "clean_repo_false_positive_rate": (
            clean_false_positive_repos / clean_repos if clean_repos else None
        ),
        "reported_poc_passes": reported_poc_passes,
        "poc_validity_rate": reported_poc_passes / prediction_count if prediction_count else None,
        "poc_verification_basis": "self_reported_not_independently_replayed",
        **{
            f"mean_{key}": sum(values) / len(values) if values else None
            for key, values in observed_metrics.items()
        },
        "metric_coverage": {key: len(values) for key, values in observed_metrics.items()},
        "per_repo": per_repo,
    }
