# 消融实验与基线对比

> 数据集：`public/val`（12 个仓库，15 个标注漏洞，4 个干净仓库）
> 评分器：任务包 `evaluate.py`（与自动评测同一套匹配/档位/参考分逻辑）
> 运行环境：Windows + Docker（完整系统行取自 `reports/metrics.json`，mode=docker；A3/A4 行来自 `--mode docker-wsl` 的消融重跑；B1/B2 为纯静态基线）
> 模型：ChatECNU `ecnu-max`，temperature=0
> 复现：`python scripts/run_ablation.py --eval-dir <任务包目录> --step baseline|variants|summary`
> 原始产物：`artifacts/ablations/`（下表所有数字来自其中的 `*_score.json` / `metrics.json`）；其中 A2–A4 的评分器原始输出另存于 `baseline/results/`（`A2_no_poc_score.json`、`A3_no_cwe798_score.json`、`A4_generic_prompt_score.json`）

## 1. 总表

| 实验 | F1 | P | R | 干净仓 FPR | PoC 有效率 | 匹配/预测/真值 | core 档 | perf 档 | 参考分 |
|---|---|---|---|---|---|---|---|---|---|
| **完整系统（官方 val）** | **1.0** | 1.0 | 1.0 | **0.0** | 0.3333 | 15/15/15 | 优秀 | 良好 | 50.3 |
| B1 关键词 grep 基线 | 0.7143 | 0.5556 | 1.0 | 0.5 | 0.0 | 15/27/15 | 未达及格 | 优秀 | 26.25 |
| B2 Semgrep-only 基线（= 去 LLM 复核） | 0.9375 | 0.8824 | 1.0 | 0.5 | 0.0 | 15/17/15 | 未达及格 | 优秀 | 26.25 |
| A2 去 PoC 验证 | 1.0 | 1.0 | 1.0 | 0.0 | 0.0 | 15/15/15 | 优秀 | 良好 | 50.3 |
| A3 去 CWE-798 规则 | 0.9286 | 1.0 | 0.8667 | 0.0 | 0.2308 | 13/13/15 | 优秀 | 良好 | 50.3 |
| A4 去课程口径 prompt | 0.75 | 1.0 | 0.6 | 0.0 | 0.5556 | 9/9/15 | 良好 | 良好 | 45.1 |

性能约束（平均步数 / 平均 token / 平均延迟）：完整系统 14.5 / 1516.6 / 29.14s；B1 1 / 0 / 0.01s；B2 1 / 0 / 6.42s；A2 同完整；A3 13.83 / 1353.2 / 27.31s；A4 14.0 / 1400.2 / 26.13s。

相对基线提升：相对 B1，F1 0.7143→1.0（+40.0%），参考分 26.25→50.3（+91.6%）；相对 B2，F1 0.9375→1.0（+6.7%），干净仓 FPR 0.5→0.0，参考分 +91.6%。

## 2. 基线

### B1 关键词 grep 基线（实现见 `baseline/baselines.py::keyword_predictions`）
7 个「关键词 → CWE」字面映射（`pickle.loads`→502、`os.path.join(BASE_DIR`→22、`shell=True`→78、`urlopen(`→918、`DEFAULT_SIGNING_KEY`→798、`.execute(`→89、`<div`→79），逐行命中即报，不去重、不看上下文。

- 27 条预测中 15 条命中（R=1.0），12 条是多余：`.execute(` 在 3 个 store 里把建表/INSERT 两行（第 7、8 行）也报了（+6），CWE-798 的模块常量第 3 行和 `return DEFAULT_SIGNING_KEY` 第 6 行各报一次（+2），val_01/val_08 的 4 个「安全近似」文件被命中（+4：`granite_view.py:7`/`kestrel_view.py:7` 是已转义的 `<div>`，`prism_fetch.py:12`/`umbra_fetch.py:12` 是主机白名单后的 `urlopen`）。→ P=0.5556、F1=0.7143。
- 干净仓 FPR=0.5（2/4）：val_01、val_08 各被报。核心档受 FPR 拖累「未达及格」。
- 结论：字面命中≠漏洞；规则必须理解「危险操作 + 缺乏防护」。

### B2 Semgrep-only 基线（实现见 `baseline/baselines.py::semgrep_predictions`）
同一份 `rules/python-security.yml`（10 条规则）直接报候选，不做 LLM 复核、不生成 PoC。

- 17 条预测，15 条命中（R=1.0），多出的 2 条正是 B2 对 val_01 `src/prism_fetch.py:12`、val_08 `src/umbra_fetch.py:12` 的 SSRF 候选（主机白名单的安全近似代码）。→ P=0.8824、F1=0.9375。
- 干净仓 FPR=0.5，核心档「未达及格」。
- 对比 B1：Semgrep 的 taint 规则与去重把多余预测从 12 降到 2（F1 0.7143→0.9375），但**静态规则无法消除近似的误报**。

## 3. 消融

设计：在完整系统（Semgrep 规则 → LLM 复核 → PoC 验证 → 报告）上逐项去掉一个组件，其余保持不变。A1（去 LLM 复核）就是 B2。

### A2 去 PoC 验证
用已有的 `artifacts/official/val_predictions.jsonl` 直接 `score`（不传 `--poc-results`）。

- 检出指标完全不变（F1=1.0、FPR=0、匹配 15/15），只有 `poc_valid_rate` 从 0.3333 变为 0.0（`poc_tier` 仍为「未达及格」，只是没有任何 PoC 通过）。
- 结论：PoC 验证阶段只影响 PoC 有效率这一列；它是独立证据，不改变检测结果本身。PoC 有效率的分母是「匹配漏洞数」，所以后续 A3/A4 中有漏检时该比例会因分母变小而升高（不是变好）。

### A3 去 CWE-798 规则
从 `rules/python-security.yml` 删掉两条 CWE-798 规则（10→8 块），其余不动，完整重跑 detect + verify-poc + score。

- 漏掉的正好是 2 个 798 漏洞：`repo_val_04 src/cobalt_auth.py:3`、`repo_val_11 src/onyx_auth.py:3`。预测 13、匹配 13 → P=1.0、R=0.8667、F1=0.9286；FPR 仍 0。
- PoC 有效率 3/13=0.2308（少了两个本来能通过的 798 PoC）。
- 结论：CWE-798 规则贡献 2 个真漏洞（recall +0.1333）；其余 7 类规则与 LLM 复核不受影响。虽然 core 档仍是优秀，但 F1/召回都出现可见下降。

### A4 去课程口径 prompt
把 `src/audit_agent/reviewer.py` 中「本次审计口径（课程数据集，务必遵守）」整块换成保守的通用口径：**不假设函数参数是外部输入；仓库内没有调用方就判 inconclusive**。其余不变重跑。

- 预测 9、匹配 9 → P=1.0、R=0.6、F1=0.75；FPR 0（val_01/08 两个安全候选仍被正确 rejected）。
- 漏的 6 个：`repo_val_03 src/delta_codec.py:6`(502)、`repo_val_04 src/ember_fetch.py:6`(918)、`repo_val_05 src/saffron_view.py:4`(79)、`repo_val_06 src/zenith_files.py:9`(22)、`repo_val_11 src/xenon_codec.py:6`(502)、`repo_val_11 src/nectar_fetch.py:6`(918)。
- trace 显示 6 个全都是模型判 `inconclusive`，理由都是「文件内无调用方，无法确认输入来源是否不受信」。
- 结论：证据链里「函数参数视为不可信输入」这条口径对召回至关重要（R 1.0→0.6，F1 −0.25）；它也是课程数据集与通用审计场景**唯一不同**的地方，写报告时要如实说明这一口径假设。

## 4. 失败案例归因（五类）

对开发中出现过和被消融暴露的失败案例，按任务书五类（规划错 / 工具选错 / 参数错 / 幻觉 / 验证失败）归类：

| 类别 | 案例（证据） | 根因 | 修复 / 处置 | 修复后指标 |
|---|---|---|---|---|
| 规划错 | 在 val 上未观察到规划错误（完整系统 15/15、0 误报） | — | — | — |
| 工具选错 | ① 早期静态规则召回只有 11/15（`docs/teacher-validation-status.md` §4）；② B2 Semgrep-only 在 val_01/08 的 SSRF 安全候选上误报（FPR 0.5） | ① 规则没覆盖 CWE-798 与 XSS 的返回 f-string 情形；② 静态规则不辨上下文 | ① 补 2 条 CWE-798 规则、XSS 改 taint 规则；② 引入 LLM 复核（semgrep + review） | 静态召回 11/15→15/15；完整系统 F1 1.0、FPR 0.5→0.0 |
| 参数错 | 早期 `semgrep scan` 未加 `--no-git-ignore`：会被 `.gitignore` 忽略的文件漏扫（commit `6dcd12e`） | 工具调用缺参数，扫描范围被仓库 `.gitignore` 静默缩小 | `src/audit_agent/tools.py` 的 run_semgrep 增加 `--no-git-ignore`（commit `6dcd12e`） | 扫描覆盖恢复，回归用例通过 |
| 幻觉 | 模型把 `ORACLE_repo_train_20_1_CWE798` 这类真实密钥值判为「占位符」而漏报 798（commit `6dcd12e`「收紧 CWE-798 占位符判定」） | 提示词让模型对值做子串匹配（`test`/`train`/`example`），真实 token 正好含这些词 | 提示词改为按代码用途判断、只对整值等于 test/example/dummy 等才排除，明确禁止子串匹配 | val CWE-798 2/2 检出，完整系统 15/15 |
| 验证失败 | 15 个匹配漏洞里 10 个 PoC 在官方评分器下判「未通过」 | ① 评测器 docker 路径 bug（`cp` 缺 `/poc_tmp/` 前缀）、marker_file 只读挂载、容器 sys.path 问题；② CWE-22/502/918/79 的 `ORACLE_…` 判定串在源码里并不存在，真实 PoC 无法产生 | ① 本地副本打 3 处补丁（原件 `evaluate.py.orig`，`docs/teacher-report.md` 已报老师）；② 无法在保持真实触发的前提下解决，只能如实报告 | 补丁后 5/15=0.3333（仅 CWE-89/798），其余 4 类上限如此 |

## 5. 结论与代价

1. **基线与完整系统的差距主要来自「复核」**：B1→B2 提升来自更强的静态规则（多余预测 12→2）；B2→完整系统把 FPR 0.5→0.0、核心档从「未达及格」到「优秀」——LLM 复核专门否掉了 2 个安全近似候选，这是基线的最大失败来源。
2. **规则覆盖决定召回**：A3 去掉 CWE-798 规则后 R 1.0→0.8667；A4 去掉口径后 R 1.0→0.6。LLM 复核不是「只看一眼」，它依赖 prompt 里的输入来源口径。
3. **PoC 验证是独立贡献**：A2 显示去掉它后检测指标不变、PoC 有效率 0.3333→0；PoC 的有效性受评测器判定串设计限制（15 个里 10 个无法被真实 PoC 通过）。
4. **成本**：完整系统平均 14.5 步、1516.6 token、29.14s/仓；Semgrep-only 基线 1 步、0 token、6.42s/仓。我们多花约 14 步和 1.5k token 换来 FPR 0.5→0.0 与 F1 0.9375→1.0。
