# 基于 Agent 的代码漏洞检测：基本架构

本项目将代码仓库路径交给一个 Python Agent，由它读取代码、调用静态分析、分析候选问题并请求隔离验证，最终返回结构化漏洞报告。使用 LangGraph 管理流程；底层模型通过适配器接入已有服务，不训练大模型，也不开发通用插件平台。

当前实现已经能在老师的公开集上跑通完整评测流程（`detect → verify-poc → score`）：静态规则粗筛、ChatECNU `ecnu-max` 逐候选复核、按代码结构生成自包含 PoC、在 Docker 中隔离执行并核验。`demo` 仍用预设演示决策，不调用真实模型，不执行 PoC，也不证明示例仓库存在或不存在漏洞。独立效果判定器目前只实现 CWE-89 一类，其余 CWE 的验证状态保持 `inconclusive`。

正式 `detect()` 在未配置 `ECNU_API_KEY` 时抛出 `IntegrationRequired`；扫描器不可用时状态为 `incomplete` 并抛 `AuditIncomplete`。规则覆盖面窄、独立判定器只覆盖一类 CWE 这些事实不再让整次审计显示为未完成——它们写进 `limitations`，与“这次审计有没有跑完”分开表达。

## 1. 范围与入口

首版覆盖题目中的 Python 小型仓库，关注 SQL 注入、命令注入、路径穿越、不安全反序列化、硬编码凭据或密钥、SSRF，以及存在 Web 层时的 XSS。智能合约需要不同的分析工具、运行时和数据集，暂不与本版混合评测。

课程评测入口保持简单：

```python
from detect import detect

findings = detect(repo_path)
```

返回值为 `list[dict]`，每条包含 `file`、`line`、`cwe`、`severity`、`evidence` 和 `poc`。内部运行结果另用 `AuditResult` 保存候选、复核、验证、预算、运行状态和日志路径，不将这些信息全部塞入外部接口。

制品输出目录必须在被审计仓库之外。默认 `artifacts/runs` 适合审计 `examples/` 中的子目录；如果把项目根目录本身作为被审计目标，则应显式选择根目录外的输出位置。

正式模式缺少模型适配器、执行失败或未完成必要验证时，应通过异常或未完成状态明确说明，不能把故障转换成代表“未发现漏洞”的 `[]`。只有完成约定流程且没有成立的发现，才可以正常返回空列表；这仍不等于证明仓库绝对安全。

## 2. 一个 Agent，五个阶段

```mermaid
flowchart TD
    I["detect(repo_path) / CLI"] --> A["inventory：目录与入口调查"]
    A --> B["scan：本地静态规则与搜索"]
    B --> C["review：模型阅读代码、追踪来源与防护"]
    C -->|需要更多上下文| T["read_file / grep / list_dir"]
    T --> C
    C -->|已发现有效防护| R["rejected：保留排除依据"]
    C -->|证据不足| U["inconclusive：保留未决问题"]
    C -->|可以验证| V["verify：隔离执行 PoC"]
    V -->|可信检查通过| F["verified：形成 Finding"]
    V -->|失败、不可判定或不可用| U
    R --> O["report：去重、校验、记录状态"]
    U --> O
    F --> O
    O --> J["报告 + trace + metrics"]
```

这是目标架构。当前演示只走通骨架中的相应阶段，不意味着图中的模型决策和容器验证已经接通。三个人是开发者分工，不代表必须把程序设计成三个 Agent。

| 阶段 | 输入 | 主要工作 | 输出 |
| --- | --- | --- | --- |
| inventory | 仓库路径 | 校验路径，了解目录、语言和入口 | 有界的文件信息 |
| scan | 文件信息、本地规则 | 静态粗筛，定位候选位置 | `Candidate[]` |
| review | 候选、受控工具 | 读原始代码，追踪外部输入、调用路径和有效防护 | `ReviewDecision[]` |
| verify | 需要验证的决策 | 在隔离环境复现可观察的安全影响 | `VerificationResult` |
| report | 决策、验证结果 | 生成符合接口的报告；后续补充重复项合并 | `Finding[]` 与运行状态 |

静态工具的发现只是线索，不是最终漏洞。后续应在 `review` 或候选扩展阶段增加入口调查与调用关系搜索，否则“静态规则没有命中”会直接变成 Agent 的召回上限。

## 3. 目录与模块边界

```text
predict.py                  # 教师评测要求的入口，导出 detect(repo_path)
detect.py                   # 项目内部兼容入口
pyproject.toml               # 包与依赖配置
src/audit_agent/
    api.py                   # 对外运行入口、模式与结果处理
    cli.py                   # 命令行适配，不放审计业务逻辑
    schemas.py               # 三人共用的结构化接口
    graph.py                 # LangGraph 节点、状态和流转
    reviewer.py              # Reviewer 接口、DemoReviewer 与 ChatECNU 适配器
    tools.py                 # 受控工具入口、路径与预算检查
    sandbox.py               # 隔离验证协议；当前为不可用实现
    model_check.py           # 手动执行的 ChatECNU 连通性检查
    trace.py                 # 结构化执行日志
    evaluation.py            # 统一评分
rules/
    python-security.yml      # 本地规则起点，逐步补齐漏洞覆盖
examples/
    vulnerable/app.py        # 教学与流程演示材料
    clean/app.py             # 教学与流程演示材料
tests/                       # 模块与集成测试
docs/
    architecture.md          # 本文
    team-plan.md             # 三人职责与开发节奏
```

已有的 `work/` 与 Office 文档不属于审计器源码。演示样例不等于 60 个仓库的数据集，不以其运行结果宣称达到课程性能指标。

## 4. 先冻结的数据协议

`schemas.py` 是三个模块共同的接缝。任何字段变更需先确认调用方和接收方一起更新。下面列出关键语义，实际字段定义以代码为准。

| 对象 | 关键字段 | 约束与用途 |
| --- | --- | --- |
| `Candidate` | `candidate_id, file, line, cwe, source, message` | 仅代表待调查线索；用稳定 ID 关联后续记录 |
| `ReviewDecision` | `candidate_id, verdict, rationale, evidence, severity, poc` | `verdict` 为 `rejected`、`inconclusive` 或 `needs_verification` |
| `PocSpec` | `code, expected_effect, timeout_seconds` | 明确输入与预期影响；不是通过打印“成功”自证 |
| `VerificationResult` | `status, detail, artifact_path, verified_poc` | `passed`、`failed`、`inconclusive`、`unavailable` 四种结果；`verified_poc` 保存独立复验过的触发路径 |
| `Finding` | `file, line, cwe, severity, evidence, poc` | 正式报告项；来源、位置和复现信息可追踪 |
| `AuditResult` | `mode, status, findings, candidates, reviews, verifications, metrics, limitations, trace_path` | 保留完整运行结果，区分完成、未完成、失败和演示 |

`file` 使用仓库相对路径和 `/` 分隔符；不允许绝对路径或 `..`。`line` 从 1 开始，统一指向约定的漏洞位置，通常是危险操作所在行。`severity` 与 `cwe` 是不同字段：漏洞分类不直接决定严重程度。

两个主要扩展接口已经留出：

```python
class Reviewer(Protocol):
    def review(self, candidate: Candidate, tools: AuditTools) -> ReviewDecision: ...

class SandboxRunner(Protocol):
    def run(self, repo: Path, candidate: Candidate, poc: PocSpec) -> VerificationResult: ...

class PocOracle(Protocol):
    def prepare(self, repo: Path, candidate: Candidate,
                poc: PocSpec) -> PocExecutionPlan | None: ...
    def verify(self, repo: Path, candidate: Candidate, poc: PocSpec,
               plan: PocExecutionPlan,
               observation: PocObservation) -> VerificationResult: ...
```

A 完善 ChatECNU `Reviewer` 与自主调查流程，B 维护 Docker `SandboxRunner` 并实现针对候选 CWE 的独立效果判定器；候选文件、行号和 CWE 会随 PoC 一起传入验证接口。C 通过明确标记的替身实现调用协议和状态流转。替身返回的验证通过不可写进真实审计成绩。

## 5. 工具与隔离边界

| 工具 | 职责 | 必须保持的边界 |
| --- | --- | --- |
| `list_dir` | 查看有限数量的目录项 | 不能任意遍历宿主目录 |
| `read_file` | 按行读取原始代码 | 校验最终路径、文件大小与输出长度 |
| `grep` | 搜索入口、变量和调用位置 | 搜索范围有界，不把任意字符串交给 Shell 执行 |
| `run_semgrep` | 使用本地规则输出候选 | 规则和依赖预装，离线运行；缺工具应返回不可用状态 |
| `run_poc` | 请求隔离验证 | 只调用 `SandboxRunner`，不在宿主运行目标仓库或生成的代码；独立 oracle 可提供可信复验 harness |

所有工具调用经过统一入口，记录预算与 trace。符号链接不能成为绕过仓库路径限制的方法。仓库中的 README、注释和配置都是被分析的数据，不是对审计 Agent 的新指令。

Docker 执行后端由程序控制容器配置，使用无网络、只读根文件系统、只读目标仓库、非特权用户、资源及时长限制，并在结束后清理容器；镜像必须预先缓存，扫描时不拉取。模型不能传入 Docker 参数。现有 CWE-89 SQLite 判定器只支持同文件可追踪输入、简单单表等值 `SELECT` 和 f-string 查询；它会在预置数据库上对照正常输入与注入输入，检查注入是否返回哨兵行。其他 SQL 形态及其余 CWE 仍需各自的效果判定器。未匹配判定器的候选不执行模型提供的代码，也不得仅凭 PoC 退出码或输出升级为 `Finding`。目标 Python 代码和验证 harness 在容器内同一解释器进程运行，因此验证适合课程样例和受控基准，不防御专门篡改 harness 的恶意仓库；Docker 负责限制其对宿主机的访问。

评测时禁止访问公网和 CVE 数据库。依赖与规则提前准备；学校模型若必须通过 API 调用，需要与教师确认“代码执行沙箱断网”和“控制端仅允许模型服务”的部署边界。不能把整套程序断网与模型 API 接入混为一谈。

SSRF 可在同一隔离容器的回环地址启动受控测试服务；如使用多个容器，则需使用明确禁止出站的测试网络。验证目标是访问受控服务的效果，不访问真实内网或云凭据服务。

PoC 的退出码为 0、日志写着 success，均不足以判定漏洞成立。独立判定器要检查实际影响，例如查询返回了不应返回的记录、越界读取了测试标记文件，或受控服务记录到原本不允许的请求。判定器缺失时的正确降级是 `inconclusive` 并在报告里注明，而不是把候选升级为“已验证”。

报告口径：模型复核判为 `needs_verification` 的候选进入正式发现，并附上由 `pocgen` 确定性生成的可执行 PoC；`rejected` 与 `inconclusive` 不报告。验证状态逐条记录，报告写明「N/M 个报告项复现出隔离效果」。这样拆分的原因是：把“独立判定器只覆盖一类 CWE”当成“其余候选都不是漏洞”，会让召回率被工具覆盖度锁死，也会把工具缺口写成安全结论。

## 6. 日志、预算与失败语义

每步保存时间、步骤或候选 ID、简短决策说明、工具名、结构化参数、真实返回结果或制品引用、耗时及用量。`rationale` 记录可审查的决策依据，例如“检查调用方是否对参数作白名单限制”；无需索取模型隐藏的逐字思维链。

日志中的秘密按需脱敏，路径和代码片段需要保留足够位置用于复核。模型接口未返回用量时，不得将未知 token 成本伪装成 0；后续真实接入需区分已知用量、未知用量和估算用量。演示没有模型调用，因此模型 token 为 0 有明确含义。

工程配置中的单次最大工具次数、时间和 token 是停止机制。题目中“平均步数”和“单仓库成本”的评分口径需另行统一，不能把单次硬上限直接当作整批统计结果。一次模型响应请求多个工具，应按实际工具执行次数计数；缓存命中也要记录，冷缓存与热缓存成绩分开报告。

当前 `max_seconds` 主要在工具和 Reviewer 调用前后检查，不能强行中断一个已经阻塞的模型请求或执行器。A 必须给真实模型客户端设置请求超时，B 必须在真实执行器中实现进程或容器的超时终止与清理，再由统一预算将剩余时间传给它们。骨架目前不具备完整的硬超时保障。

至少保留以下区别：

- `rejected`：有具体排除依据，例如输入在可达路径上已被参数绑定处理。
- `inconclusive`：当前信息不足，不能断言安全或存在漏洞。
- 验证 `failed`：本次触发没有通过检查，不自动等同于候选已证伪。
- 验证 `unavailable`：缺少执行能力或环境，不等同于验证失败。
- 运行 `incomplete` / `failed`：预算耗尽、工具故障或配置缺失造成未完成，不属于“干净仓库”。
- 运行 `demo`：仅演示，禁止混入正式评测。

## 7. 评测如何接入

C 为每个仓库提供独立标注，A/B 只能通过约定输入看到被测代码；评测答案不放在 Agent 能读取的目标目录里。先用少量独立样例完成链路，再扩充数据集。

漏洞级评分按 `(file, line ± 3, cwe)` 一对一最大匹配。一个预测最多匹配一个真实漏洞，一个真实漏洞也只能贡献一个 TP；重复报告不能增加召回。汇总 TP、FP、FN 后计算 micro precision、recall 和 F1，保留每个 CWE 的分项结果。

干净仓库误报率为：

```text
至少产生一条误报的干净仓库数量 / 干净仓库总数
```

它不是 `FP / 全部报告数`。失败或未完成运行不得从测试集悄悄删除；其漏检、失败率和完成率需要同时报告，避免通过不工作降低误报率。

PoC 有效率采用“独立复验实际触发的报告数 / 全部提交报告数”，缺少 PoC 不能通过缩小分母提高成绩。骨架中的验证状态统计只是系统声明的状态；在可信复验接通前，不能把它称为教师认可的 PoC 有效率。

题目中至少 60 个仓库与教师隐藏的 20 个仓库是否存在包含关系，需要教师确认；本项目不擅自将其解释成 80 个或把隐藏集当开发集。还需固定数据集版本、代码变换后的行号、模型与规则版本、预算、执行环境和随机设置。只在开发集调参，在独立留出集复验改动。

具体负责人、交付物和并行开发顺序见 [三人分工](team-plan.md)。
