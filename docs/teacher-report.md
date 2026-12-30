# 关于学生端评测包（vuln-agent-eval-student）的三处问题

写这份说明的目的是请老师确认正式评分环境，而不是为结果找理由：即使按修复后的评测器、用真实触发的 PoC 跑，我们能在公开验证集上拿到的 PoC 有效率上限也只有 5/15，原因是评分器的判定串有 4 类 CWE 在仓库源码里不存在。

复现环境：Windows 11、Docker Desktop 29.7.2、镜像 `python:3.12-slim` 已缓存、`evaluate.py` 为随课程包下发的版本（`teacher_eval/vuln-agent-eval-student/evaluate.py`）。

---

## 1. Docker 执行 PoC 的路径错误：PoC 实际没有运行

`execute_poc_in_sandbox()` 把 PoC 写到宿主的临时目录并挂载到容器 `/poc_tmp`，但容器里的命令是从 `/workspace` 复制：

```python
"-v", f"{tmp}:/poc_tmp:rw",
"sh", "-c",
"cp /workspace/run_poc.py /tmp/run_poc.py 2>/dev/null || true; "
"python /tmp/run_poc.py",
```

复制失败被 `|| true` 吞掉，随后执行的是不存在的 `/tmp/run_poc.py`，容器直接报 `can't open file`，判定器返回 `False`，于是**任何 PoC 都会被记为“验证失败”**，无论它是否真的能触发漏洞。

最小复现（只需要一个打印固定字符串的 PoC，不需要任何漏洞代码）：

```bash
# repo 目录随便一个空目录即可，oracle 用 stdout_contains
python evaluate.py verify-poc \
  --annotations <随便构造的 annotations.jsonl，poc_oracle = {"type":"stdout_contains","value":"SMOKE_EXPECTED"}> \
  --predictions <预测文件，poc 为 print("SMOKE_EXPECTED")> \
  --repos <repo 目录> --mode docker --output out.jsonl
```

预期 `poc_verified: [true]`，实际 `[false]`。把命令里的 `/workspace/run_poc.py` 改成 `/poc_tmp/run_poc.py` 后，同一个用例通过。

**请确认**：正式评分环境用的是不是同一版 `evaluate.py`。

## 2. `marker_file` 判定器要求往只读挂载里写文件

CWE-78 的 oracle 是 `{"type": "marker_file", "value": "ORACLE_<repo>_<n>_CWE78.flag"}`，判定器在宿主侧检查 `work_dir / value` 是否存在。

判定器自己的 `-v f"{work_dir}:/workspace:ro"`（随包版本）让容器无法在仓库目录里创建文件，所以命令注入即使成功也写不出标记文件。本地副本已改成 `:rw`。

**请确认**：正式环境是否允许 PoC 在被审计仓库目录中写文件；如果不允许，`marker_file` 类判定需要改成写到 `/tmp` 或输出到 stdout。

## 3. 四类 CWE 的判定串无法由真实触发产生

`build_dataset.py` 给每个漏洞生成 `poc_oracle`，取值固定为 `ORACLE_<repo_id>_<序号>_<CWE>`。逐类检查公开验证集里的 15 个标注漏洞后：

| CWE | 判定方式 | 判定串在仓库里是否存在 | 真实 PoC 能否命中 |
|---|---|---|---|
| CWE-89 | `stdout_contains` | 存在（`init_db()` 里的数据库种子行） | 能 |
| CWE-798 | `stdout_contains` | 存在（`DEFAULT_SIGNING_KEY = '<token>'`） | 能 |
| CWE-78 | `marker_file` | 不适用（由注入命令创建） | 文件名未知，不能 |
| CWE-22 | `stdout_contains` | 不存在（`data/` 下只有 `readme.txt`） | 不能 |
| CWE-502 | `stdout_contains` | 不存在 | 不能 |
| CWE-918 | `stdout_contains` | 不存在（容器断网） | 不能 |
| CWE-79 | `stdout_contains` | 不存在 | 不能 |

例如 `repo_val_03/src/delta_codec.py` 只有：

```python
import pickle
def delta_decode_state(raw_bytes: bytes) -> object:
    return pickle.loads(raw_bytes)
```

判定要求输出里出现 `ORACLE_repo_val_03_1_CWE502`。真实的反序列化利用能执行任意代码，但**无法产生评分器要求的那一串**——仓库里没有任何地方提到它。CWE-22/918/79 同理：越界读到的文件、SSRF 请求的响应、渲染出的 HTML 里都不可能凭空出现这个字符串。

结果是：**这四类的 PoC 只能靠“把判定串自己打印出来”通过**，而判定串的命名规则写在随包下发的 `build_dataset.py` 里、仓库名又是目录名，等于任何人都能构造。这个指标因此不再衡量“PoC 是否真的触发漏洞”；反过来，诚实实现的 PoC 永远拿不到这四类的分。

公开集上我们的实测：`val` 15 个标注漏洞全部检出（精确率 1.00、召回率 1.00、4 个干净仓库零误报），`train` 36 个标注漏洞全部检出（9 个干净仓库零误报）。提交的 51 个 PoC 在老师的 Docker 里都能真实执行并产生效果，但按 `score` 只有 **16 个通过**（val 5/15、train 11/36）——全部是 CWE-89 与 CWE-798。

**建议**（任选其一）：
1. 判定串改为“由 PoC 自选、但必须由目标代码产生”的形式，例如允许 `stdout_contains` 匹配 `poc_verified` 之外的证据；
2. 为需要外部数据参与的类型预置可知的哨兵：CWE-22 在基准目录外放一个含哨兵的文件、CWE-918 起一个本地 stub 服务、CWE-79 把哨兵作为输入传入；
3. 这四类改为人工复核，不计入自动 PoC 有效率。

## 4. 附带一个实现层面的坑（不是错误，但会影响所有学生）

容器里执行的是 `python /tmp/run_poc.py`，`cwd=/workspace`。Python 把**脚本所在目录**（`/tmp`）放进 `sys.path[0]`，**不把 cwd 放进去**，所以 `from src.yarrow_store import ...` 这类写法会 `ModuleNotFoundError`，而只打印字符串的最小 PoC 却能通过——看起来像“PoC 生成失败”，实际是路径问题。

**建议**：在容器命令里加 `PYTHONPATH=/workspace`，或改成 `python -c` 从仓库根执行。我们的 PoC 现在自己 `sys.path.insert`，两种情况都能跑，但其他同学很可能会踩这个坑。

---

## 我们本地怎么处理的

- 上面第 1、2 条只改了**本地副本** `teacher_eval/vuln-agent-eval-student/evaluate.py`，没有改动随包原件的行为假设；提交用的仍是课程规定的 `predict.py:detect()` 接口。
- 第 3 条我们没有用“打印判定串”的方式刷分，报告里的 PoC 都是真实触发路径；因此 PoC 有效率停在 0.33。
- 所有结果与命令都在 `artifacts/official/` 下可复现：`val_predictions.jsonl`、`val_poc.jsonl`、`val_score.json`。
