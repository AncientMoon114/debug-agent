#!/usr/bin/env python3
"""消融实验与基线：在 val 上用老师 evaluate.py 打分，结果写 artifacts/ablations/。

实验设计（报告分析要求 >=3 组消融 + 基线）：
  B1_keyword          朴素关键词 grep 基线（keyword -> CWE，不去重、不看上下文）
  B2_semgrep          Semgrep-only 基线（= 去掉 LLM 复核的消融）
  A2_no_poc           去掉 PoC 验证（已有 val_predictions.jsonl 不加 --poc-results 打分）
  A3_no_cwe798        去掉 CWE-798 两条规则后重跑完整管线
  A4_generic_prompt   去掉 reviewer prompt 的“课程口径”块、改成保守通用口径后重跑完整管线

用法（仓库根目录）：
  python scripts/run_ablation.py --eval-dir <老师评测包> --step baseline
  python scripts/run_ablation.py --eval-dir <老师评测包> --step variants
  python scripts/run_ablation.py --eval-dir <老师评测包> --step summary
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))

from baseline.baselines import keyword_predictions, semgrep_predictions  # noqa: E402


def load_annotations(eval_dir: Path) -> list[dict]:
    path = eval_dir / "public" / "val" / "annotations.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")


def run_score(eval_dir: Path, preds_path: Path, score_path: Path) -> dict:
    if score_path.exists():
        score_path.unlink()
    argv = [
        sys.executable, str(eval_dir / "evaluate.py"), "score",
        "--annotations", str(eval_dir / "public" / "val" / "annotations.jsonl"),
        "--predictions", str(preds_path), "--output", str(score_path),
    ]
    subprocess.run(argv, check=True)
    return json.loads(score_path.read_text(encoding="utf-8"))


def copy_submission(dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(
        REPO_ROOT, dst,
        ignore=shutil.ignore_patterns("artifacts", "__pycache__", ".pytest_cache", "*.pyc", ".git",
                                      ".env", ".venv", "teacher_eval", "semgrep-mcp"),
    )


def make_no_cwe798(dst: Path) -> None:
    path = dst / "rules" / "python-security.yml"
    text = path.read_text(encoding="utf-8")
    head, *blocks = text.split("\n  - id: ")
    keep = [b for b in blocks if "cwe: CWE-798" not in b]
    path.write_text(head + "".join("\n  - id: " + b for b in keep), encoding="utf-8")
    print(f"[no_cwe798] 规则块 {len(blocks)} -> {len(keep)}")


GENERIC_PROMPT = """通用审计口径（本次不使用课程数据集提示）：
- 只有当给定代码本身足以证明不受信输入到达危险操作时，才判 needs_verification。
- 如果函数参数的输入来源无法从仓库内确认（例如没有调用方），或关键上下文缺失，判 inconclusive。
- 若文件内存在针对该危险操作的有效防护（参数绑定、参数列表、路径校验、主机白名单、转义等），判 rejected。

"""


def make_generic_prompt(dst: Path) -> None:
    path = dst / "audit_agent" / "reviewer.py"
    text = path.read_text(encoding="utf-8")
    start = text.index("本次审计口径（课程数据集，务必遵守）：")
    end = text.index("最终只输出一个 JSON 对象")
    text = text[:start] + GENERIC_PROMPT + text[end:]
    path.write_text(text, encoding="utf-8")
    print("[generic_prompt] 已把课程口径块替换为保守通用口径")


def run_variant(name: str, mutate, eval_dir: Path, out_dir: Path, mode: str) -> None:
    work_dir = out_dir / "_variants" / name
    run_dir = out_dir / name
    run_dir.mkdir(parents=True, exist_ok=True)
    submission = work_dir / "submission"
    copy_submission(submission)
    mutate(submission)
    subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "run_official_eval.py"),
         "--split", "val", "--mode", mode, "--eval-dir", str(eval_dir),
         "--submission", str(submission), "--out-dir", str(run_dir)],
        check=True, cwd=str(REPO_ROOT),
    )


def summarize(eval_dir: Path, out_dir: Path) -> None:
    official = json.loads((REPO_ROOT / "artifacts" / "official" / "metrics.json").read_text(encoding="utf-8"))

    def from_score(path: Path) -> dict:
        return json.loads(path.read_text(encoding="utf-8"))

    rows = [("完整系统（官方 val）", official)]
    for label, path in (("B1 关键词 grep 基线", out_dir / "B1_keyword_score.json"),
                        ("B2 Semgrep-only 基线（=去 LLM 复核）", out_dir / "B2_semgrep_score.json"),
                        ("A2 去 PoC 验证", out_dir / "A2_no_poc_score.json")):
        if path.exists():
            rows.append((label, json.loads(path.read_text(encoding="utf-8"))))
    for name, label in (("A3_no_cwe798", "A3 去 CWE-798 规则"),
                        ("A4_generic_prompt", "A4 去课程口径 prompt")):
        score_file = out_dir / name / "metrics.json"
        if score_file.exists():
            rows.append((label, json.loads(score_file.read_text(encoding="utf-8"))))

    def ref_points(m: dict):
        if m.get("reference_points") is not None:
            return m["reference_points"]
        return (m.get("estimated_points") or {}).get("automatic_subtotal", {}).get("reference_points")

    lines = ["| 实验 | F1 | P | R | clean FPR | PoC 有效率 | 匹配/预测/真值 | core | perf | 参考分 |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for label, m in rows:
        lines.append("| {l} | {f1} | {p} | {r} | {fpr} | {poc} | {mt}/{pr}/{gt} | {core} | {perf} | {pts} |".format(
            l=label, f1=m.get("f1"), p=m.get("precision"), r=m.get("recall"),
            fpr=m.get("clean_repo_fpr"), poc=m.get("poc_valid_rate"),
            mt=m.get("matched_vulns"), pr=m.get("predicted_vulns"), gt=m.get("ground_truth_vulns"),
            core=m.get("core_tier"), perf=m.get("performance_tier"), pts=ref_points(m)))
    table = "\n".join(lines) + "\n"
    (out_dir / "summary.md").write_text(table, encoding="utf-8")
    print(table)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--eval-dir", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "artifacts" / "ablations")
    ap.add_argument("--step", choices=("baseline", "variants", "summary", "all"), default="baseline")
    ap.add_argument("--only", choices=("A3_no_cwe798", "A4_generic_prompt"), default=None,
                    help="variants 步骤只跑其中一个（重试时用）")
    ap.add_argument("--mode", choices=("auto", "docker", "docker-wsl", "local"), default="auto",
                    help="variants 步骤 verify-poc 的执行方式，传给 run_official_eval.py（默认 auto）")
    args = ap.parse_args()
    eval_dir = args.eval_dir.resolve()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    repos_dir = eval_dir / "public" / "val" / "repos"
    annotations = load_annotations(eval_dir)

    if args.step in ("baseline", "all"):
        rows = keyword_predictions(repos_dir, annotations)
        pred = out_dir / "B1_keyword_predictions.jsonl"
        write_jsonl(pred, rows)
        run_score(eval_dir, pred, out_dir / "B1_keyword_score.json")
        print("[B1_keyword] done")

        rows = semgrep_predictions(repos_dir, annotations, REPO_ROOT / "rules" / "python-security.yml")
        pred = out_dir / "B2_semgrep_predictions.jsonl"
        write_jsonl(pred, rows)
        run_score(eval_dir, pred, out_dir / "B2_semgrep_score.json")
        print("[B2_semgrep] done")

        run_score(eval_dir, REPO_ROOT / "artifacts" / "official" / "val_predictions.jsonl",
                  out_dir / "A2_no_poc_score.json")
        print("[A2_no_poc] done")

    if args.step in ("variants", "all"):
        if args.only in (None, "A3_no_cwe798"):
            run_variant("A3_no_cwe798", make_no_cwe798, eval_dir, out_dir, args.mode)
        if args.only in (None, "A4_generic_prompt"):
            run_variant("A4_generic_prompt", make_generic_prompt, eval_dir, out_dir, args.mode)

    if args.step in ("summary", "all"):
        summarize(eval_dir, out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
