# 智能体代码安全审计：课程项目

本项目用 **Python + LangGraph 单 Agent** 组织仓库审计，提供教师要求的 `detect(repo_path) -> list[dict]` 入口。
流程是「静态规则粗筛 → ChatECNU 模型逐候选复核 → 生成 PoC 并在隔离容器中执行 → 汇总报告」。
在老师的公开验证集上，正式入口可以完整跑完并给出结果：**12 个仓库、15 个标注漏洞全部命中、4 个干净仓库零误报**。
其余限制（规则只覆盖七类 CWE、只有 CWE-89 有独立效果判定器）写在 `docs/teacher-validation-status.md`。

## 目录结构

```text
.
├── predict.py / detect.py   # 教师入口：detect(repo_path) -> list[dict]
├── src/audit_agent/         # 源码（LangGraph 流程、工具、复核器、PoC 生成、沙箱）
├── rules/                   # 本地 Semgrep 规则（10 条，覆盖七类 CWE）
├── baseline/                # 两个基线实现与结果（B1 关键词 grep、B2 Semgrep-only）
├── scripts/                 # 一键评测 run_official_eval.py、消融实验 run_ablation.py
├── tests/                   # 单元测试
├── reports/                 # ablation.md、metrics.json（make eval 生成）、final_report.pdf
├── docs/                    # 架构、分工、验证状态、给老师的评测包问题说明
├── Makefile                 # make setup / make test / make eval
├── requirements.txt         # 锁定版本
└── .env.example             # 环境变量模板（.env 不提交）
```

## 一键复现

```powershell
make setup                      # 建 .venv、装 requirements.txt、安装本包
make test                       # pytest + 覆盖率（reports/coverage_html）
make eval                       # 用老师评测器跑 detect → verify-poc → score，生成 reports/metrics.json
make eval SPLIT=train           # 跑训练集（默认 val）
```

`make eval` 需要：老师评测包解压到 `teacher_eval/vuln-agent-eval-student/`（或 `EVAL_DIR=...` 指定）、`.env` 中配置 `ECNU_API_KEY`、以及可用的 Docker（`EVAL_MODE=docker|local|auto` 可选，`auto` 会先探测 Docker 守护进程）。`make eval` 会把同一份指标同时写到 `artifacts/official/metrics.json` 和任务书要求的 `reports/metrics.json`。

## 先运行演示

在项目根目录用 PowerShell 执行（不要求先激活 venv）：

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev,scanner]"
.\.venv\Scripts\python.exe -m audit_agent.cli examples/vulnerable --mode demo
.\.venv\Scripts\python.exe -m audit_agent.cli examples/clean --mode demo
.\.venv\Scripts\python.exe -m pytest
```

演示只实际执行：列文件 → 搜索 `execute` → 读取代码 → 保留未决候选 → 保存结果。
两个示例都会有候选，这是刻意展示“出现危险函数不等于存在漏洞”。
`status=demo`、`findings=[]` **不表示安全**；这里没有模型判断，没有执行 PoC，也不能据此计算课程检测指标。

每次运行在 `artifacts/runs/<run_id>/` 保存 `trace.jsonl` 与 `result.json`。
工具调用数和耗时来自真实运行；演示未调用模型，因此 token 为 0。
日志含读取的代码，应按目标仓库权限管理，不要公开提交含秘密的日志。

## 配置 ChatECNU 模型

已按你提供的地址和模型名预设 ChatECNU 配置。先复制 `.env.example` 为 `.env`，只在本机填写 `ECNU_API_KEY`；不要把密钥贴到聊天或提交到 Git。程序仅读取 `ECNU_API_KEY`，不会使用其他服务的密钥变量。`ECNU_BASE_URL` 与 `ECNU_MODEL` 可在 `.env` 中按需改写。

```powershell
Copy-Item .env.example .env
# 用编辑器打开 .env，在 ECNU_API_KEY= 后填写自己的密钥
.\.venv\Scripts\python.exe -m pip install -e ".[dev,scanner]"
.\.venv\Scripts\python.exe -m audit_agent.model_check
```

最后一条命令会实际调用 `ecnu-max` 并产生少量 API 用量；只有你填好密钥后再手动运行。代码候选审阅会把相关源码片段发给 ChatECNU，因此运行前确认课程代码可以提交给该服务。

`model_check` 已在本机成功收到 `ecnu-max` 回复。它只检查模型连接，不等同于完整仓库审计。

## 当前实现与下一步

| 部分 | 当前状态 | 下一步负责人 |
|---|---|---|
| Python 入口、CLI、LangGraph 五阶段 | 正式流程在老师公开集上可跑完 | A |
| 共享数据结构、trace、工具次数/时间/用量账本 | 已实现基础版本 | A；接口变更三人共同确认 |
| `list_dir/read_file/grep` | 有边界和大小限制的可运行工具 | B |
| `run_semgrep` | 10 条本地规则覆盖七类 CWE，含函数参数作为候选来源 | B 扩展规则与正反例 |
| 模型审阅器 | ChatECNU `ecnu-max` 适配器；按「模块级函数即对外入口」的口径判定 | A |
| `run_poc` + `pocgen` | Docker 执行后端；PoC 由代码结构确定性生成，可在老师的隔离环境里直接运行 | B 为其余 CWE 补独立效果判定器 |
| 评测 | 一对一匹配、误报率、PoC 有效率与成本统计 | C |
| 数据集 | `examples/mini_benchmark` 28 个微型仓库 + 老师公开 train/val | C |

### 老师公开集的实测结果

> 老师下发的评测包不在本仓库里（属于课程资料，不随代码分发）。把 `vuln-agent-eval-学生专用.zip` 解压到 `teacher_eval/vuln-agent-eval-student/` 后，下面的命令和 `artifacts/official/` 里记录的结果才可复现；缺这个目录时程序其余部分照常工作，只有 `audit_agent.teacher_diagnostics` 和下面三段命令需要它。

用老师评测包跑完整流程（`detect → verify-poc → score`，Docker 模式）：

| 集合 | 仓库 | 标注漏洞 | 命中 | 精确率 | 召回率 | F1 | 干净仓库误报 | PoC 有效率 |
|---|---|---|---|---|---|---|---|---|
| train | 28 | 36 | 36 | 1.00 | 1.00 | 1.00 | 0/9 | 11/36 = 0.31 |
| val | 12 | 15 | 15 | 1.00 | 1.00 | 1.00 | 0/4 | 5/15 = 0.33 |

两个集合的核心指标都是「优秀」，性能约束都是「良好」（平均约 14.5 步、约 1.5k token、约 29 秒/仓库），机器评测参考分 50.3 / 55。PoC 有效率未达 0.40 不是检测器的问题：老师评分器为 CWE-22/502/918/79 指定的判定串（`poc_oracle`）在仓库源码里根本不存在，只有 CWE-89（数据库种子）和 CWE-798（硬编码密钥）能靠真实触发打印出来。详见 `docs/teacher-report.md`。

**一键复现**：把评测包解压到 `teacher_eval/vuln-agent-eval-student/`（或用 `--eval-dir` 指定），在项目根目录运行：

```powershell
python scripts/run_official_eval.py --split val      # 也可以 --split train
```

脚本依次调用老师 `evaluate.py` 的 `detect → verify-poc → score`，产物写到 `artifacts/official/` 与任务书要求的 `reports/metrics.json`。`--mode auto`（默认）：Docker 守护进程可用就用 docker 模式；否则若 WSL 里有 Docker 引擎用 docker-wsl；都没有才退回 local 模式。也可显式 `--mode docker|docker-wsl|local` 或 `--skip-poc`。

> 注：老师评测包本地副本的 Docker 路径有两处缺陷（PoC 写到 `/poc_tmp` 却从 `/workspace` 复制；`/workspace` 只读挂载导致 marker 文件写不进去），本地 `evaluate.py` 副本已修，原始文件备份为 `teacher_eval/vuln-agent-eval-student/evaluate.py.orig`；未改动老师分发的原始 zip。生成的 PoC 自己引导 `sys.path`，不依赖评测器补 `PYTHONPATH`。

### 消融实验与基线（reports/ablation.md）

用 `scripts/run_ablation.py` 在 `public/val` 上做了 2 个基线和 4 组消融（同一套老师评分器）：

| 实验 | F1 | 干净仓 FPR | PoC 有效率 | 核心档 | 参考分 |
|---|---|---|---|---|---|
| 完整系统 | 1.0 | 0.0 | 0.3333 | 优秀 | 50.3 |
| B1 关键词 grep 基线 | 0.7143 | 0.5 | 0.0 | 未达及格 | 26.25 |
| B2 Semgrep-only 基线（= 去 LLM 复核） | 0.9375 | 0.5 | 0.0 | 未达及格 | 26.25 |
| A2 去 PoC 验证 | 1.0 | 0.0 | 0.0 | 优秀 | 50.3 |
| A3 去 CWE-798 规则 | 0.9286 | 0.0 | 0.2308 | 优秀 | 50.3 |
| A4 去课程口径 prompt | 0.75 | 0.0 | 0.5556 | 良好 | 45.1 |

完整对比、失败归因五分类见 `reports/ablation.md`；基线实现与结果在 `baseline/`。复现：`python scripts/run_ablation.py --eval-dir <任务包目录> --step baseline|variants|summary`。

### 批量评测静态规则基线

在项目根目录运行：

```powershell
.\.venv\Scripts\python.exe -m audit_agent.benchmark
```

入口逐仓库调用本地 Semgrep，读取 `evaluation/mini_benchmark/ground_truth.json`，按 `(文件, 行号 ± 3, CWE)` 计算 TP、FP、FN、F1、召回率和干净仓库误报率；报告写入 `artifacts/evaluations/`。同一文件、同一 CWE 且 Semgrep 源码范围重叠的候选会合并，原始与合并后数量都保存在报告中。这是 Semgrep 静态基线，不调用模型、不执行 PoC，因此 PoC 有效率显示为未评测。每个仓库的扫描状态和耗时会保存在同一份 JSON 报告中。

未配置 `ECNU_API_KEY` 时，`detect()` 会抛出 `IntegrationRequired`，不会将缺失模型伪装成空漏洞列表。
扫描器不可用（或注入的替身报告不可用）时状态是 `incomplete`，`detect()` 会抛 `AuditIncomplete` 而不是返回空列表；`partial`（个别文件解析失败）只记录为覆盖限制，不影响输出。规则覆盖范围窄、只有 CWE-89 有独立判定器这类事实写在 `limitations` 里，与“这次审计有没有跑完”是两件事。

CLI 返回码：演示/完整执行为 0，未完成审计为 2，异常为 1；演示结果始终另外标识 `status=demo`。
审计本项目根目录时，需通过 `--output-dir` 指定目标仓库之外的目录，避免写入待审计代码。

## 三人怎样开始

- **A：Agent 与模型接入** — `api.py`、`graph.py`、`reviewer.py`、`trace.py`。先对接学校实际提供的模型 API，再增加自主选择工具、上下文管理和有限重试。
- **B：工具与漏洞验证** — `tools.py`、`sandbox.py`、`rules/`。为七类规则补正反例和覆盖说明；为目标 CWE 编写独立效果判定器，不能依赖 PoC 自报结果。
- **C：数据集与评测** — `evaluation.py`、`examples/`、`tests/`，后续新增正式数据和私有标注目录。先固定匹配口径，再构建正反例和复验程序。

详见 [系统架构](docs/architecture.md) 和 [三人分工与两周排期](docs/team-plan.md)。

## 关键接口

```python
# 教师入口；需要本机 .env 中的 ECNU_API_KEY
from detect import detect
findings = detect("path/to/repository")

# 开发入口，可注入真实模型审阅器和容器执行器
from audit_agent.api import run_audit
result = run_audit("path/to/repository", reviewer=my_reviewer, sandbox=my_sandbox)
```

数据流：`Candidate` → `ReviewDecision` → `PocSpec` → `VerificationResult` → `Finding`。

报告口径：模型复核判为 `needs_verification` 的候选会进入正式发现，并附上由 `src/audit_agent/pocgen.py` 确定性生成的自包含 PoC（脚本自己引导 `sys.path`，不依赖仓库布局，也不含任何评分侧常量）。`rejected` 与 `inconclusive` 不进报告，但保留在运行记录的 `reviews` 里。

隔离验证是加分证据而不是门票：`verifications` 里 `passed` 表示独立判定器已确认效果（目前只有 CWE-89），其余为 `inconclusive`/`unavailable`，报告会写明「N/M 个报告项复现出隔离效果」，不会把「没能复现」写成「不存在漏洞」。`passed` 必须由可信执行器检查真实效果，不能信任 PoC 自己打印“成功”。

`Budget.record_tokens(input_tokens, output_tokens)` 由模型适配器记录成功调用的用量（当前禁用 SDK 自动重试）。
当前预算检查位于调用边界，**不是强制终止所有子进程的硬超时机制**；模型超时由 A 接入客户端实现，容器限时和清理由 B 实现。
`max_tool_calls=25` 是本地保护配置；课程指标是平均步数，正式实验需另行固定每仓库上限。

## 规则与运行环境

`rules/python-security.yml` 提供 SQL 注入、命令注入、路径穿越、不安全反序列化、硬编码密钥、SSRF 和 XSS 的起步候选规则。部分规则用 taint mode 追踪函数内的输入到危险操作；跨函数调用链和未列出的输入来源仍可能漏报。规则也可能误报，Semgrep 命中必须经过上下文审阅。

Semgrep CLI 通过 `scanner` 可选依赖安装；当前版本支持 Windows 本机运行。安装依赖与拉取镜像放在评测准备阶段，正式审计禁用网络检索，并使用本地规则。本地规则与关闭指标上报不能代替操作系统层的断网；模型调用通道与被审计程序的隔离边界需要分别配置。

PoC 默认不执行。`detect()` 这个教师入口在检测到 Docker CLI 时会自动选择 Docker 后端；普通 `run_audit()` 仍只在明确设置 `AUDIT_POC_BACKEND=docker` 时启用。Docker Engine 必须已启动，`AUDIT_POC_DOCKER_IMAGE` 指定的镜像必须已在本机缓存（默认 `python:3.12-slim`），执行时不会拉取镜像。容器使用 `--network=none`、只读根文件系统、只读目标仓库、非特权用户、资源限制和超时清理。目标仓库代码只在容器中导入，不会在宿主机执行；需要的第三方 Python 包必须提前放入审计用镜像。

生成的 PoC 与评分器无关：CWE-89 用注入输入触发永真条件，CWE-78 用 `;` 追加命令，CWE-22 用 `..` / 绝对路径读出基准目录外的探针文件，CWE-502 用 pickle 载荷执行代码，CWE-918 用 `file://` 读容器本地文件，CWE-79 用脚本标签验证未转义，CWE-798 通过模块函数取回硬编码密钥。八个真实样例已在老师同款容器（脚本放 `/tmp`、`cwd=/workspace`、断网）里逐个跑通。

当前 Docker 配置带有一个范围很窄的 CWE-89 SQLite 判定器：它只支持同一 Python 文件内能追到输入来源的、单表单等值 `SELECT` f-string 查询。判定器会在容器中导入候选函数，分别用正常值和注入值访问预置数据库，并比较哨兵记录是否只在注入时返回；它不执行模型生成的任意 PoC 代码。其他 SQL 形态和 CWE 仍返回 `inconclusive`。PoC 输出或退出码本身不能证明漏洞。目标 Python 代码与判定器在容器内同一解释器进程运行，因此此验证适合课程样例与受控基准，不防御专门篡改测试 harness 的恶意仓库；Docker 仍负责限制其对宿主机的访问。

架构参考：[LangGraph Graph API](https://docs.langchain.com/oss/python/langgraph/graph-api)、
[Semgrep CLI](https://docs.semgrep.dev/cli-reference)。

## 数据与学术规范

- 公开集 `public/train`、`public/val` 由老师任务包中的 `build_dataset.py` 生成，属于课程资料，不随本仓库分发；本仓库不包含隐藏测试集，也不包含任何由隐藏测试集派生的文件。评测结果均来自公开集与自建的 28 仓库微型基准（`examples/mini_benchmark`）。
- 本项目面向公开集开发与调参：所有指标、消融实验和阈值都来自公开集与自建微型基准。
- 报告中的失败归因、消融实验和基线对比见 `reports/ablation.md` 与 `reports/final_report.pdf`。

## 大模型辅助编程使用声明

本项目在开发过程中使用了 AI 编程助手（Codex / DeepSeek Harness）辅助：编写和修改部分工具函数、测试用例、文档与评测脚本，以及排查环境问题。核心算法与设计（图结构、候选复核口径、PoC 生成规则、评分匹配逻辑）由小组成员确认和审查，所有代码与实验结果均经过本地运行验证。模型调用（ChatECNU `ecnu-max`）属于被审计 Agent 的运行时依赖，不是训练数据来源。
