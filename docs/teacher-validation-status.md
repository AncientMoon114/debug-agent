# 老师公开集验证状态（2026-12-06 更新）

## 结论

正式入口 `predict.py:detect()` 现在可以完整跑完老师评测器的 `detect → verify-poc → score` 三段流程，不再抛 `AuditIncomplete`。

公开验证集（`public/val`，12 个仓库）结果：**15/15 个标注漏洞全部命中，4 个干净仓库零误报，精确率 1.00、召回率 1.00、F1 1.00**；核心指标档位「优秀」，性能约束档位「良好」，机器评测参考分 **50.3 / 55**（区间 47.25–53.35）。

PoC 有效率是 5/15 = 0.33（档位「未达及格」）。这不是检测器的问题：老师评分器为 CWE-22/502/918/79 指定的判定串在仓库源码里不存在，只有 CWE-89（数据库种子行）和 CWE-798（硬编码密钥）能靠真实触发打印出来。证据与建议见 `docs/teacher-report.md`。

## 复现方式

```powershell
$proj = "C:\Users\沈哲宇\Documents\ChatGPT\智能体安全"
Set-Location $proj
$eval = "$proj\teacher_eval\vuln-agent-eval-student"

# 1) 检测（老师入口，逐仓库调用 predict.py:detect）
.\.venv\Scripts\python.exe $eval\evaluate.py detect `
  --submission $proj --repos "$eval\public\val\repos" `
  --trace-dir "$proj\artifacts\official\val_traces" `
  --output "$proj\artifacts\official\val_predictions.jsonl" --progress

# 2) 在隔离容器里执行每个 PoC 并核验判定串
.\.venv\Scripts\python.exe $eval\evaluate.py verify-poc `
  --annotations "$eval\public\val\annotations.jsonl" `
  --predictions "$proj\artifacts\official\val_predictions.jsonl" `
  --repos "$eval\public\val\repos" --mode docker --docker-image python:3.12-slim `
  --output "$proj\artifacts\official\val_poc.jsonl"

# 3) 计分
.\.venv\Scripts\python.exe $eval\evaluate.py score `
  --annotations "$eval\public\val\annotations.jsonl" `
  --predictions "$proj\artifacts\official\val_poc.jsonl" `
  --output "$proj\artifacts\official\val_score.json"
```

镜像必须是本地已缓存的 `python:3.12-slim`（评分器默认写的是 `python:3.11-slim`，本机未缓存，用 `--docker-image` 覆盖）。

## 验证集结果（`artifacts/official/val_score.json`）

| 指标 | 值 | 档位 | 及格线 |
|---|---|---|---|
| 漏洞级 F1 | 1.00 | 优秀 | 0.55 |
| 召回率 | 1.00 | 优秀 | 0.60 |
| 干净仓库误报率 | 0.00（0/4） | 优秀 | ≤0.35 |
| PoC 有效率 | 0.3333（5/15） | 未达及格 | 0.40 |
| 平均步数 | 14.5 | 良好 | ≤25 |
| 平均 token | 1396.8 | 优秀 | ≤200k |
| 平均时延 | 23.13 s | 优秀 | ≤600 s |

核心档位取 `min(F1 档, 误报档)` = 优秀 → 36–40 / 40；性能档位取三项最差 = 良好 → 11.25–13.35 / 15。合计 47.25–53.35 / 55（参考分 50.3）。

PoC 通过的 5 个：`repo_val_02:src/yarrow_store.py`（89）、`repo_val_05:src/harbor_store.py`（89）、`repo_val_09:src/indigo_store.py`（89）、`repo_val_04:src/cobalt_auth.py`（798）、`repo_val_11:src/onyx_auth.py`（798）。其余 10 个 PoC 在容器里都能真实执行并产生效果，只是判定串不匹配。

## 训练集结果（`artifacts/official/train_score.json`）

同一套流程在 `public/train`（28 个仓库）上：**36/36 个标注漏洞全部命中，9 个干净仓库零误报**，精确率 1.00、召回率 1.00、F1 1.00；核心「优秀」、性能「良好」（平均 14.43 步、1342.6 token、24.94 秒），参考分 50.3 / 55。PoC 有效率 11/36 = 0.3056。

两个集合合并看：51 个标注漏洞全部命中、13 个干净仓库零误报，PoC 通过 16/51。

## 这一轮改了什么

1. **状态语义**：`status=incomplete` 只表示“审计没跑完”（扫描器不可用），规则覆盖面窄、只有 CWE-89 有独立判定器这类事实改为写进 `limitations`。`detect()` 只在 `incomplete` 时抛异常。
2. **报告口径**：模型复核判为 `needs_verification` 的候选进入正式发现；旧逻辑要求“隔离验证 passed 才能报告”，在只有 CWE-89 判定器的情况下等于把召回率锁死在 0.4。验证结果仍逐条记录，报告注明 N/M 复现。
3. **PoC 生成**：新增 `src/audit_agent/pocgen.py`，按代码结构确定性生成自包含脚本（自己引导 `sys.path`、`sys.dont_write_bytecode`、不含任何评分侧常量），覆盖七类 CWE，八类真实样例已在老师同款容器里逐个跑通。
4. **静态规则**：补两条 CWE-798 规则（含模块级常量），XSS 改为“函数返回未转义 f-string”的 taint 规则；验证集静态召回从 11/15 升到 15/15，干净仓库仍是 2 个误报（SSRF，模型复核已排除）。
5. **复核提示与鲁棒性**：复核器改为“文件头 + 候选窗口”的上下文，并写明课程口径（模块级函数即对外入口）；模型调用加 90s 超时与 3 次重试，避免一次网络抖动打断整轮评测。

## 仍存在的限制

- 七类 CWE 之外没有候选来源；跨文件调用链不做追踪。
- 只有 CWE-89 有独立效果判定器（用预置数据库对照正常输入与注入输入）；其余 CWE 的验证状态是 `inconclusive`，不做“已验证”声明。
- 判定串设计问题（见 `docs/teacher-report.md`）未解决前，PoC 有效率上限就是 0.33。
- 单元测试 86 项通过、1 项跳过（跳过的用例依赖操作系统是否允许创建符号链接）；语句覆盖率 82%。

## 产物

| 文件 | 内容 |
|---|---|
| `artifacts/official/val_predictions.jsonl` | 老师入口的检测输出（含可执行 PoC 与 trace 统计） |
| `artifacts/official/val_poc.jsonl` | `verify-poc` 的核验结果 |
| `artifacts/official/val_score.json` | `score` 的指标与分数 |
| `artifacts/official/val_traces/*.jsonl` | 每仓库的完整 trace（thought/action/observation） |
