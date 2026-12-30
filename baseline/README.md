# 基线（baseline）

两个在 `public/val` 上用同一套老师 `evaluate.py` 打分跑出来的基线。
实现在 `baseline/baselines.py`（`keyword_predictions` / `semgrep_predictions`，由 `scripts/run_ablation.py` 调用），结果在 `baseline/results/`。

| 基线 | 做法 | F1 | P | R | 干净仓 FPR | core 档 | 参考分 |
|---|---|---|---|---|---|---|---|
| B1 关键词 grep | 7 个「关键词→CWE」字面映射，逐行命中即报，不去重、不看上下文 | 0.7143 | 0.5556 | 1.0 | 0.5 | 未达及格 | 26.25 |
| B2 Semgrep-only | 同一份 10 条 Semgrep 规则直接报候选（不 LLM 复核、不生成 PoC） | 0.9375 | 0.8824 | 1.0 | 0.5 | 未达及格 | 26.25 |

对照：完整系统 F1 1.0、干净仓 FPR 0.0、参考分 50.3（见 `reports/ablation.md` 与 `reports/metrics.json`）。

## 复现

```powershell
python scripts/run_ablation.py --eval-dir <老师评测包目录> --step baseline
```

会生成 `artifacts/ablations/B1_keyword_*.jsonl/json`、`B2_semgrep_*.jsonl/json` 与 `A2_no_poc_score.json`。

## 结果文件

- `results/B1_keyword_score.json` / `results/B2_semgrep_score.json`：老师评分器的原始输出
- `results/B1_keyword_predictions.jsonl` / `results/B2_semgrep_predictions.jsonl`：逐仓库预测
- `results/A2_no_poc_score.json` / `results/A3_no_cwe798_score.json` / `results/A4_generic_prompt_score.json`：消融 A2–A4 的老师评分器原始输出（与 `reports/ablation.md` 数字一致）
- `results/summary.md`：所有实验的对照表（由 `scripts/run_ablation.py --step summary` 生成）
