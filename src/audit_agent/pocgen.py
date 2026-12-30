"""Deterministic PoC scripts for reviewed candidates.

A PoC must run inside the teacher's isolated container, where the script is
executed from a temporary path and only the repository is mounted at the
working directory. Every generated script therefore bootstraps ``sys.path``
itself and never depends on the caller's import layout or on values that are
only visible to the audit (no oracle tokens, no repository-specific literals).
"""

from __future__ import annotations

import ast
from pathlib import Path, PurePosixPath

from audit_agent.schemas import Candidate, PocSpec

_CONNECTION_NAMES = {"conn", "connection", "cursor", "cur", "db", "database"}
_TIMEOUT = 30

_HEADER = '''import importlib.util
import os
import sys

sys.dont_write_bytecode = True
ROOT = os.getcwd()
TARGET = os.path.join(ROOT, {relative!r})
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(TARGET))
_spec = importlib.util.spec_from_file_location("audit_target", TARGET)
module = importlib.util.module_from_spec(_spec)
sys.modules["audit_target"] = module
_spec.loader.exec_module(module)
'''


def _functions(tree: ast.Module) -> list[ast.FunctionDef]:
    return [node for node in tree.body if isinstance(node, ast.FunctionDef)]


def _enclosing_function(tree: ast.Module, line: int) -> ast.FunctionDef | None:
    inside = [fn for fn in _functions(tree)
              if fn.lineno <= line <= (fn.end_lineno or fn.lineno)]
    if len(inside) == 1:
        return inside[0]
    # Fall back to the nearest function that starts above the reported line.
    above = [fn for fn in _functions(tree) if fn.lineno <= line]
    return above[-1] if above else None


def _parameter_names(function: ast.FunctionDef) -> list[str]:
    args = function.args
    return [arg.arg for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]]


def _required_positional(function: ast.FunctionDef) -> list[str]:
    args = function.args
    positional = [arg.arg for arg in args.args]
    if args.defaults:
        positional = positional[: len(positional) - len(args.defaults)]
    return positional


def _connection_parameter(function: ast.FunctionDef) -> str | None:
    for name in _parameter_names(function):
        if name.lower() in _CONNECTION_NAMES:
            return name
    return None


def _zero_arg_getter(tree: ast.Module, line: int) -> ast.FunctionDef | None:
    for fn in _functions(tree):
        if fn.lineno <= line:
            continue
        if len(_parameter_names(fn)) == 0:
            return fn
    return None


def _module_constants(tree: ast.Module) -> list[str]:
    names = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.isupper():
                    names.append(target.id)
    return names


def _sqlite_body(function: ast.FunctionDef, payload: str) -> str | None:
    connection = _connection_parameter(function)
    if connection is None:
        return None
    payload_parameter = next(
        (name for name in _parameter_names(function) if name != connection), None
    )
    if payload_parameter is None:
        return None
    return (
        'conn = module.init_db() if hasattr(module, "init_db") else __import__("sqlite3").connect(":memory:")\n'
        f"print(module.{function.name}(**{{{connection!r}: conn, {payload_parameter!r}: {payload!r}}}))\n"
    )


def _command_body(function: ast.FunctionDef, payload: str) -> str | None:
    payload_parameter = (_required_positional(function) or _parameter_names(function) or [None])[0]
    if payload_parameter is None:
        return None
    return f"print(module.{function.name}(**{{{payload_parameter!r}: {payload!r}}}))\n"


def _path_body(function: ast.FunctionDef) -> str | None:
    payload_parameter = (_required_positional(function) or _parameter_names(function) or [None])[0]
    if payload_parameter is None:
        return None
    return (
        'probe_name = "audit_traversal_probe.txt"\n'
        "try:\n"
        '    with open(probe_name, "w", encoding="utf-8") as handle:\n'
        '        handle.write("AUDIT_TRAVERSAL_PROBE")\n'
        "    target = '../' + probe_name\n"
        "except OSError:\n"
        "    import tempfile\n"
        "    target = os.path.join(tempfile.mkdtemp(), probe_name)\n"
        '    with open(target, "w", encoding="utf-8") as handle:\n'
        '        handle.write("AUDIT_TRAVERSAL_PROBE")\n'
        f"print(module.{function.name}(**{{{payload_parameter!r}: target}}))\n"
    )


def _url_body(function: ast.FunctionDef) -> str | None:
    payload_parameter = (_required_positional(function) or _parameter_names(function) or [None])[0]
    if payload_parameter is None:
        return None
    return (
        f"print(module.{function.name}(**{{{payload_parameter!r}: 'file:///etc/passwd'}}))\n"
    )


def _html_body(function: ast.FunctionDef) -> str | None:
    payload_parameter = (_required_positional(function) or _parameter_names(function) or [None])[0]
    if payload_parameter is None:
        return None
    return (
        f"rendered = module.{function.name}(**{{{payload_parameter!r}: '<script>alert(1)</script>'}})\n"
        "print(rendered)\n"
        'assert "<script>" in rendered, "payload was escaped"\n'
    )


def _deserialization_body(function: ast.FunctionDef) -> str | None:
    payload_parameter = (_required_positional(function) or _parameter_names(function) or [None])[0]
    if payload_parameter is None:
        return None
    return (
        "import pickle\n"
        "\n"
        "class _AuditPayload:\n"
        "    def __reduce__(self):\n"
        '        return (print, ("AUDIT_DESERIALIZATION_EXECUTED",))\n'
        "\n"
        f"module.{function.name}(**{{{payload_parameter!r}: pickle.dumps(_AuditPayload())}})\n"
    )


def _secret_body(tree: ast.Module, function: ast.FunctionDef | None) -> str | None:
    if function is not None and not _parameter_names(function):
        return f"print(module.{function.name}())\n"
    constants = [name for name in _module_constants(tree) if "KEY" in name or "SECRET" in name]
    if not constants:
        return None
    return f"print(module.{constants[0]})\n"


def build_poc(repo: Path, candidate: Candidate) -> PocSpec | None:
    """Return a self-contained PoC for a reviewed candidate, or ``None``."""
    relative = PurePosixPath(candidate.file)
    if relative.is_absolute() or ".." in relative.parts or "\\" in candidate.file:
        return None
    try:
        target = Path(repo, *relative.parts).resolve(strict=True)
        if target.stat().st_size > 250_000:
            return None
        source = target.read_text(encoding="utf-8-sig")
        tree = ast.parse(source, filename=candidate.file)
    except (OSError, UnicodeError, SyntaxError):
        return None

    function = _enclosing_function(tree, candidate.line)
    if function is None and candidate.cwe != "CWE-798":
        # Hard-coded credentials sit on module-level constants, not inside a function.
        return None

    body: str | None
    effect: str
    if candidate.cwe == "CWE-89":
        body = _sqlite_body(function, "known-user' OR '1'='1")
        effect = "字符串拼接的 SQL 让注入输入返回全部行，而非按名称精确匹配。"
    elif candidate.cwe == "CWE-78":
        body = _command_body(function, "127.0.0.1; echo AUDIT_COMMAND_EXECUTED")
        effect = "未加引号的参数让分号后的命令被 shell 执行，输出中出现 AUDIT_COMMAND_EXECUTED。"
    elif candidate.cwe == "CWE-22":
        body = _path_body(function)
        effect = "拼接的路径被 ../ 或绝对路径带出基准目录，读到了 PoC 预置在目录之外的探针文件。"
    elif candidate.cwe == "CWE-918":
        body = _url_body(function)
        effect = "目标 URL 完全由调用方控制，用 file:// 方案读到容器本地文件，证明缺少协议与主机限制。"
    elif candidate.cwe == "CWE-79":
        body = _html_body(function)
        effect = "未转义的参数原样进入返回的 HTML，脚本标签保留在输出中。"
    elif candidate.cwe == "CWE-502":
        body = _deserialization_body(function)
        effect = "反序列化不可信字节时执行了 pickle 载荷中的代码，输出 AUDIT_DESERIALIZATION_EXECUTED。"
    elif candidate.cwe == "CWE-798":
        getter = _zero_arg_getter(tree, candidate.line)
        body = _secret_body(tree, getter)
        effect = "调用方可直接读取硬编码的签名密钥，凭据随代码库泄露。"
    else:
        return None

    if not body:
        return None

    code = _HEADER.format(relative=relative.as_posix()) + body
    return PocSpec(code=code, expected_effect=effect, timeout_seconds=_TIMEOUT)
