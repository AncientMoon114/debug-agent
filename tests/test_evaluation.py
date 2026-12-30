"""Evaluator tests use only unittest, so they also run before pytest installs."""

import copy
import unittest

from audit_agent.evaluation import evaluate_cases


def finding(line=10, *, file="src/auth.py", cwe="CWE-89", **extra):
    return {"file": file, "line": line, "cwe": cwe, **extra}


def case(repo_id="repo", *, gold=None, predictions=None, status="completed", metrics=None):
    value = {
        "repo_id": repo_id,
        "ground_truth": gold if gold is not None else [],
        "predictions": predictions if predictions is not None else [],
        "status": status,
    }
    if metrics is not None:
        value["metrics"] = metrics
    return value


class EvaluationTests(unittest.TestCase):
    def test_overlapping_windows_need_maximum_not_greedy_matching(self):
        # p=13 can match either gold, but p=9 can only match gold=10.
        result = evaluate_cases([case(
            gold=[finding(10), finding(15)],
            predictions=[finding(13), finding(9)],
        )])
        self.assertEqual((result["tp"], result["fp"], result["fn"]), (2, 0, 0))
        self.assertEqual(result["f1"], 1.0)
        self.assertEqual(result["per_repo"][0]["matches"], [
            {"prediction_index": 0, "ground_truth_index": 1},
            {"prediction_index": 1, "ground_truth_index": 0},
        ])

    def test_duplicate_predictions_count_as_false_positives(self):
        result = evaluate_cases([case(
            gold=[finding()], predictions=[finding(), finding()]
        )])
        self.assertEqual((result["tp"], result["fp"], result["fn"]), (1, 1, 0))
        self.assertEqual(result["precision"], 0.5)
        self.assertAlmostEqual(result["f1"], 2 / 3)

    def test_matching_requires_file_cwe_and_inclusive_line_tolerance(self):
        result = evaluate_cases([case(
            gold=[finding()],
            predictions=[finding(13), finding(14), finding(file="src/other.py"),
                         finding(cwe="CWE-78")],
        )])
        self.assertEqual((result["tp"], result["fp"], result["fn"]), (1, 3, 0))
        exact = evaluate_cases([case(gold=[finding()], predictions=[finding(11)])], 0)
        self.assertEqual((exact["tp"], exact["fp"], exact["fn"]), (0, 1, 1))

    def test_failed_runs_retain_gold_and_costs_but_earn_no_credit(self):
        result = evaluate_cases([
            case("failed", gold=[finding()], status="failed",
                 predictions=[finding(verification_status="passed")],
                 metrics={"tool_calls": 6}),
            case("completed", gold=[finding()], predictions=[finding()],
                 metrics={"tool_calls": 2}),
        ])
        self.assertEqual((result["tp"], result["fp"], result["fn"]), (1, 1, 1))
        self.assertEqual(result["failed_runs"], 1)
        self.assertEqual(result["repo_count"], 2)
        self.assertEqual(result["mean_tool_calls"], 4)
        self.assertEqual(result["poc_validity_rate"], 0)

    def test_demo_runs_are_rejected_instead_of_scored_as_clean(self):
        with self.assertRaisesRegex(ValueError, "demo"):
            evaluate_cases([case(status="demo")])

    def test_incomplete_runs_are_counted_as_unsuccessful_with_separate_totals(self):
        result = evaluate_cases([
            case("incomplete", gold=[finding()], predictions=[finding()], status="incomplete"),
            case("failed", gold=[finding()], status="failed"),
            case("completed"),
        ])
        self.assertEqual((result["tp"], result["fp"], result["fn"]), (0, 1, 2))
        self.assertEqual(result["failed_runs"], 2)
        self.assertEqual(result["error_runs"], 1)
        self.assertEqual(result["incomplete_runs"], 1)
        self.assertEqual(result["completed_runs"], 1)

    def test_clean_false_positive_rate_counts_repositories_not_findings(self):
        result = evaluate_cases([
            case("clean1", predictions=[finding(), finding()]),
            case("clean2"),
            case("clean3", status="failed"),
            case("vulnerable", gold=[finding()], predictions=[finding()]),
        ])
        self.assertEqual(result["clean_repo_count"], 3)
        self.assertEqual(result["clean_false_positive_repo_count"], 1)
        self.assertAlmostEqual(result["clean_repo_false_positive_rate"], 1 / 3)
        self.assertEqual(result["failed_runs"], 1)

    def test_poc_rate_denominator_includes_missing_and_failed_verification(self):
        result = evaluate_cases([case(predictions=[
            finding(verification_status="passed"), finding(),
            finding(verification_status="failed"),
            finding(verification_status="inconclusive"),
            finding(verification_status="unavailable"),
        ])])
        self.assertEqual(result["reported_poc_passes"], 1)
        self.assertEqual(result["poc_validity_rate"], 0.2)
        self.assertIn("not_independently_replayed", result["poc_verification_basis"])

    def test_missing_costs_are_not_silently_converted_to_zero(self):
        result = evaluate_cases([
            case("one", metrics={"tool_calls": 8, "total_tokens": 100,
                                 "duration_seconds": 2.5}),
            case("two", metrics={"total_tokens": 0}),
            case("three"),
        ])
        self.assertEqual(result["mean_tool_calls"], 8)
        self.assertEqual(result["mean_total_tokens"], 50)
        self.assertEqual(result["mean_duration_seconds"], 2.5)
        self.assertEqual(result["metric_coverage"], {
            "tool_calls": 1, "total_tokens": 2, "duration_seconds": 1,
        })

    def test_empty_dataset_and_empty_predictions_have_explicit_denominators(self):
        result = evaluate_cases([])
        self.assertEqual(result["f1"], 0)
        self.assertIsNone(result["clean_repo_false_positive_rate"])
        self.assertIsNone(result["poc_validity_rate"])
        self.assertIsNone(result["mean_tool_calls"])
        self.assertEqual(result["metric_coverage"]["tool_calls"], 0)
        missed = evaluate_cases([case(gold=[finding()])])
        self.assertEqual(missed["fn"], 1)
        self.assertEqual(missed["recall"], 0)

    def test_invalid_or_noncanonical_paths_are_rejected(self):
        for path in ("/etc/passwd", "../auth.py", "src/../auth.py", "C:/auth.py",
                     "C:auth.py", r"src\auth.py", "", "./auth.py", "src//auth.py",
                     "src/", "src/\x00auth.py"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                evaluate_cases([case(gold=[finding(file=path)])])

    def test_invalid_finding_fields_are_rejected(self):
        for invalid_line in ("10", 1.5, 0, -1, True, None):
            with self.subTest(line=invalid_line), self.assertRaises(ValueError):
                evaluate_cases([case(gold=[finding(invalid_line)])])
        for invalid_cwe in ("89", "cwe-89", "CWE-0", "CWE-089", "CWE-89\n", None):
            with self.subTest(cwe=invalid_cwe), self.assertRaises(ValueError):
                evaluate_cases([case(predictions=[finding(cwe=invalid_cwe)])])
        with self.assertRaises(ValueError):
            evaluate_cases([case(predictions=[finding(verification_status="success")])])

    def test_invalid_metrics_are_rejected(self):
        invalid = [
            ("tool_calls", "5"), ("tool_calls", 1.5), ("tool_calls", True),
            ("total_tokens", -1), ("total_tokens", None),
            ("duration_seconds", float("nan")),
            ("duration_seconds", float("inf")), ("duration_seconds", -0.1),
        ]
        for key, value in invalid:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                evaluate_cases([case(metrics={key: value})])

    def test_invalid_cases_and_tolerance_are_rejected(self):
        for invalid_cases in (None, {}, [None], [{}], [case(), case()],
                              [case(status="unknown")], [case(repo_id=" ")]):
            with self.subTest(cases=invalid_cases), self.assertRaises(ValueError):
                evaluate_cases(invalid_cases)
        for tolerance in (-1, 0.5, "3", True):
            with self.subTest(tolerance=tolerance), self.assertRaises(ValueError):
                evaluate_cases([], tolerance)

    def test_inputs_are_not_mutated(self):
        cases = [case(gold=[finding()], predictions=[finding()], metrics={"tool_calls": 2})]
        before = copy.deepcopy(cases)
        evaluate_cases(cases)
        self.assertEqual(cases, before)


if __name__ == "__main__":
    unittest.main()
