#!/usr/bin/env python3
"""一键评测：用老师下发的 evaluate.py 依次跑 detect -> verify-poc -> score，并汇总 metrics.json。

用法（在仓库根目录）：
    python scripts/run_official_eval.py --split val
    python scripts/run_official_eval.py --split train
    python scripts/run_official_eval.py --split val --mode local --eval-dir <老师评测包目录>

前提：
    老师评测包不在仓库内。把 vuln-agent-eval-学生专用.zip 解压到
    teacher_eval/vuln-agent-eval-student/，或用 --eval-dir 指向 evaluate.py 所在目录。

说明：
    * --mode auto（默认）：有 docker 就用 docker 模式核验 PoC，否则退回 local 模式。
    * --skip-poc：不跑 verify-poc（只算检测指标，PoC 有效率记为未评测）。
    * 每次运行会先删除上次的 *_predictions.jsonl / *_poc.jsonl / *_score.json（老师脚本拒绝覆盖已有输出）。
    * 结果写到 artifacts/official/：<split>_predictions.jsonl、<split>_poc.jsonl、
      <split>_score.json、<split>_traces/*.jsonl，以及汇总的 metrics.json。
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def metric_path(path: Path) -> str:
    """在 metrics.json 里记录相对仓库根的 POSIX 路径，避免把本机绝对路径写进提交文件。"""
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def run_step(argv: list[str], *, cwd: Path) -> None:
    print("\n$ " + " ".join(str(a) for a in argv), flush=True)
    subprocess.run(argv, cwd=str(cwd), check=True)


def to_wsl_path(path: Path) -> str:
    """把 Windows 绝对路径（C:\\...）转成 WSL 里的 /mnt/c/... 形式。"""
    s = str(path.resolve())
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:].replace(chr(92), '/')}"
    return s


def docker_ready() -> bool:
    """Docker CLI exists AND the daemon answers."""
    if not shutil.which("docker"):
        return False
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=20)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def wsl_docker_ready(distro: str) -> bool:
    """WSL 里有没有可用的 Docker 守护进程。"""
    try:
        r = subprocess.run(["wsl", "-d", distro, "-u", "root", "--", "docker", "info"],
                           capture_output=True, timeout=20)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", choices=("train", "val"), default="val", help="用哪个公开划分（默认 val）")
    ap.add_argument("--eval-dir", type=Path, default=REPO_ROOT / "teacher_eval" / "vuln-agent-eval-student",
                    help="老师评测包目录（含 evaluate.py 与 public/）")
    ap.add_argument("--submission", type=Path, default=REPO_ROOT, help="提交目录，里面要有 predict.py")
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "artifacts" / "official")
    ap.add_argument("--report-metrics", type=Path, default=REPO_ROOT / "reports" / "metrics.json",
                    help="任务书要求的提交用指标文件（默认 reports/metrics.json）")
    ap.add_argument("--mode", choices=("auto", "docker", "docker-wsl", "local"), default="auto",
                    help="verify-poc 的执行方式；auto = 有 docker 用 docker，WSL 里有 docker 用 docker-wsl，否则 local")
    ap.add_argument("--wsl-distro", default="Ubuntu", help="docker-wsl 模式使用的 WSL 发行版")
    ap.add_argument("--docker-image", default="python:3.12-slim", help="docker 模式使用的镜像")
    ap.add_argument("--timeout", type=int, default=15, help="单个 PoC 超时秒数")
    ap.add_argument("--skip-poc", action="store_true", help="跳过 verify-poc")
    ap.add_argument("--python", default=sys.executable, help="用来跑老师 evaluate.py 的解释器")
    args = ap.parse_args()

    eval_dir = args.eval_dir.resolve()
    evaluate_py = eval_dir / "evaluate.py"
    split_dir = eval_dir / "public" / args.split
    annotations = split_dir / "annotations.jsonl"
    repos = split_dir / "repos"
    missing = [p for p in (evaluate_py, annotations, repos) if not p.exists()]
    if missing:
        print("找不到以下路径（老师评测包解压到 teacher_eval/ 了吗？）：", file=sys.stderr)
        for p in missing:
            print(f"  - {p}", file=sys.stderr)
        return 2

    submission = args.submission.resolve()
    if not (submission / "predict.py").is_file():
        print(f"提交目录缺少 predict.py：{submission}", file=sys.stderr)
        return 2

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    preds = out_dir / f"{args.split}_predictions.jsonl"
    poc_out = out_dir / f"{args.split}_poc.jsonl"
    score_out = out_dir / f"{args.split}_score.json"
    metrics_out = out_dir / "metrics.json"
    trace_dir = out_dir / f"{args.split}_traces"

    # 老师脚本拒绝覆盖已存在的输出文件；这里先清掉上一轮同名产物。
    for stale in (preds, poc_out, score_out):
        if stale.exists():
            stale.unlink()

    mode = args.mode
    if mode == "auto":
        if docker_ready():
            mode = "docker"
        elif wsl_docker_ready(args.wsl_distro):
            mode = "docker-wsl"
        else:
            mode = "local"
    print(f"split={args.split}  mode={mode}  submission={submission}", flush=True)
    print(f"eval_dir={eval_dir}", flush=True)
    print(f"out_dir={out_dir}", flush=True)

    # 1) detect：逐仓库调用 predict.py:detect()，同时抓 trace 统计
    run_step([args.python, str(evaluate_py), "detect",
              "--submission", str(submission), "--repos", str(repos),
              "--trace-dir", str(trace_dir), "--output", str(preds), "--progress"], cwd=submission)

    # 2) verify-poc（可选）+ 3) score
    if not args.skip_poc:
        if mode == "docker-wsl":
            # Windows 没有 Docker Desktop、但 WSL 里装了 Docker 引擎：在 WSL 里跑 verify-poc，
            # 路径参数转成 /mnt/<盘符>/...，容器仍按老师的 docker 模式执行。
            cmd = ["wsl", "-d", args.wsl_distro, "-u", "root", "--", "python3", to_wsl_path(evaluate_py),
                   "verify-poc",
                   "--annotations", to_wsl_path(annotations), "--predictions", to_wsl_path(preds),
                   "--repos", to_wsl_path(repos), "--mode", "docker",
                   "--docker-image", args.docker_image, "--timeout", str(args.timeout),
                   "--output", to_wsl_path(poc_out)]
        else:
            cmd = [args.python, str(evaluate_py), "verify-poc",
                   "--annotations", str(annotations), "--predictions", str(preds),
                   "--repos", str(repos), "--mode", mode, "--timeout", str(args.timeout),
                   "--output", str(poc_out)]
            if mode == "docker":
                cmd += ["--docker-image", args.docker_image]
        run_step(cmd, cwd=submission)
        run_step([args.python, str(evaluate_py), "score",
                  "--annotations", str(annotations), "--predictions", str(preds),
                  "--poc-results", str(poc_out), "--output", str(score_out)], cwd=submission)
    else:
        run_step([args.python, str(evaluate_py), "score",
                  "--annotations", str(annotations), "--predictions", str(preds),
                  "--output", str(score_out)], cwd=submission)

    # 4) 汇总：把老师 score 的关键字段压成一张表，方便写报告 / 做消融对比
    score = json.loads(score_out.read_text(encoding="utf-8"))
    perf = score.get("performance", {}) or {}
    subtotal = (score.get("estimated_points", {}) or {}).get("automatic_subtotal", {}) or {}
    metrics = {
        "split": args.split,
        "mode": mode,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "poc_measured": not args.skip_poc,
        "repos": score.get("repos"),
        "clean_repos": score.get("clean_repos"),
        "ground_truth_vulns": score.get("ground_truth_vulns"),
        "predicted_vulns": score.get("predicted_vulns"),
        "matched_vulns": score.get("matched_vulns"),
        "precision": score.get("precision"),
        "recall": score.get("recall"),
        "f1": score.get("f1"),
        "clean_false_positives": score.get("clean_false_positives"),
        "clean_repo_fpr": score.get("clean_repo_fpr"),
        "poc_verified_matched": score.get("poc_verified_matched") if not args.skip_poc else None,
        "poc_valid_rate": score.get("poc_valid_rate") if not args.skip_poc else None,
        "core_tier": score.get("core_tier"),
        "performance_tier": score.get("performance_tier"),
        "avg_steps": (perf.get("avg_steps") or {}).get("mean"),
        "avg_tokens": (perf.get("avg_tokens") or {}).get("mean"),
        "avg_latency_s": (perf.get("avg_latency_s") or {}).get("mean"),
        "reference_points": subtotal.get("reference_points"),
        "artifacts": {
            "predictions": metric_path(preds),
            "poc_results": metric_path(poc_out) if not args.skip_poc else None,
            "score": metric_path(score_out),
            "traces": metric_path(trace_dir),
        },
        "score": score,
    }
    metrics_out.write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report_metrics = args.report_metrics.resolve()
    report_metrics.parent.mkdir(parents=True, exist_ok=True)
    report_metrics.write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("\n=== 汇总 ===")
    print(f"split={args.split}  mode={mode}")
    print(f"漏洞级  precision={metrics['precision']}  recall={metrics['recall']}  f1={metrics['f1']}")
    print(f"干净仓库 误报={metrics['clean_false_positives']}/{metrics['clean_repos']}  fpr={metrics['clean_repo_fpr']}")
    print(f"PoC 有效率 = {metrics['poc_valid_rate']}  （{metrics['poc_verified_matched']} 条）")
    print(f"档位  core={metrics['core_tier']}  performance={metrics['performance_tier']}  参考分={metrics['reference_points']}")
    print(f"指标汇总已写入 {metrics_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
