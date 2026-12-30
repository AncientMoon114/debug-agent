"""Fail-closed PoC execution backends and candidate-specific verification oracles."""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol
from uuid import uuid4

from audit_agent.schemas import Candidate, PocSpec, VerificationResult


class SandboxRunner(Protocol):
    def run(self, repo: Path, candidate: Candidate, poc: PocSpec) -> VerificationResult: ...


@dataclass(frozen=True)
class PocObservation:
    """Bounded output from the untrusted PoC process for an independent oracle."""

    returncode: int | None
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    timed_out: bool
    duration_seconds: float


@dataclass(frozen=True)
class PocExecutionPlan:
    """Trusted harness source prepared for a candidate-specific oracle."""

    source: str
    nonce: str


class PocOracle(Protocol):
    """Trusted project-specific logic that checks an observable security effect."""

    def prepare(self, repo: Path, candidate: Candidate,
                poc: PocSpec) -> PocExecutionPlan | None: ...

    def verify(self, repo: Path, candidate: Candidate, poc: PocSpec,
               plan: PocExecutionPlan, observation: PocObservation) -> VerificationResult: ...


class SQLiteInjectionOracle:
    """Independently replay a narrow SQLite string-concatenation SQLi pattern.

    Supported shape: a module-level Python function containing an ``execute``
    call for a single-table SELECT with one equality predicate, where that query
    is built from exactly one f-string value. The value must be a function
    argument that a same-file caller obtains from ``input()`` or a common web
    request accessor. Unsupported shapes remain inconclusive.
    """

    _MARKER = "__AUDIT_SQLI_VALUE__"
    _RESULT_PREFIX = "__AUDIT_SQLI_RESULT__"
    _IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
    _QUERY = re.compile(
        r"\s*select\s+(?P<projection>[A-Za-z0-9_.*`,\"\s]+?)"
        r"\s+from\s+(?P<table>[A-Za-z_][A-Za-z0-9_]*)"
        r"\s+where\s+(?P<column>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
        r"['\"]?__AUDIT_SQLI_VALUE__['\"]?\s*;?\s*\Z",
        re.IGNORECASE,
    )
    _CONNECTION_NAMES = {"connection", "conn", "db", "database"}
    _CURSOR_NAMES = {"cursor", "cur"}
    _SOURCE_ACCESSORS = {
        "args", "form", "values", "json", "get", "get_json", "getlist",
        "query_params", "path_params", "GET", "POST",
    }

    def prepare(self, repo: Path, candidate: Candidate,
                poc: PocSpec) -> PocExecutionPlan | None:
        if candidate.cwe != "CWE-89":
            return None
        relative = PurePosixPath(candidate.file)
        if (not candidate.file or relative.is_absolute() or ".." in relative.parts
                or "\\" in candidate.file):
            return None
        try:
            target = (repo / Path(*relative.parts)).resolve(strict=True)
            root = repo.resolve(strict=True)
            if not target.is_relative_to(root) or not target.is_file():
                return None
            if target.stat().st_size > 250_000:
                return None
            source = target.read_text(encoding="utf-8-sig")
            tree = ast.parse(source, filename=candidate.file)
        except (OSError, UnicodeError, SyntaxError, ValueError, RuntimeError):
            return None

        function, query_template, formatted_names = self._candidate_function(
            tree, candidate.line,
        )
        if function is None or query_template is None or len(formatted_names) != 1:
            return None
        sql = self._QUERY.fullmatch(query_template)
        if not sql:
            return None

        projection = sql.group("projection").strip()
        table = sql.group("table")
        where_column = sql.group("column")
        projected_columns = self._projection_columns(projection)
        if projected_columns is None:
            return None
        columns = list(dict.fromkeys(projected_columns + [where_column]))
        if not all(self._IDENTIFIER.fullmatch(name) for name in [table, *columns]):
            return None

        parameter_kinds = self._parameter_kinds(function, formatted_names)
        if parameter_kinds is None:
            return None
        input_parameters = {name for name, kind in parameter_kinds.items() if kind == "payload"}
        local_input = formatted_names.intersection(self._source_names(function))
        if not input_parameters and not local_input:
            return None
        if input_parameters and not (
            self._input_reaches_function(tree, function, input_parameters)
            or self._is_entry_point(tree, function)
        ):
            return None

        nonce = uuid4().hex
        config = {
            "file": relative.as_posix(),
            "function": function.name,
            "input_name": sorted(formatted_names)[0],
            "parameters": parameter_kinds,
            "table": table,
            "columns": columns,
            "where_column": where_column,
            "payload": "known-user' OR '1'='1",
            "control_payload": "known-user",
            "sentinel": f"__AUDIT_SENTINEL_{nonce}__",
            "nonce": nonce,
        }
        return PocExecutionPlan(
            source=self._HARNESS.replace("__CONFIG_LITERAL__", repr(json.dumps(config))),
            nonce=nonce,
        )

    def verify(self, repo: Path, candidate: Candidate, poc: PocSpec,
               plan: PocExecutionPlan,
               observation: PocObservation) -> VerificationResult:
        if observation.returncode != 0:
            return VerificationResult(
                status="inconclusive",
                detail=f"SQLite verification harness exited with code {observation.returncode}.",
            )
        if observation.stdout_truncated:
            return VerificationResult(
                status="inconclusive",
                detail="SQLite verification output exceeded the capture limit.",
            )
        result_lines = [line[len(self._RESULT_PREFIX):]
                        for line in observation.stdout.splitlines()
                        if line.startswith(self._RESULT_PREFIX)]
        if len(result_lines) != 1:
            return VerificationResult(
                status="inconclusive",
                detail="SQLite verification did not return one structured result.",
            )
        try:
            result = json.loads(result_lines[0])
        except json.JSONDecodeError:
            return VerificationResult(
                status="inconclusive",
                detail="SQLite verification returned malformed result data.",
            )
        if result.get("nonce") != plan.nonce:
            return VerificationResult(
                status="inconclusive",
                detail="SQLite verification result did not match this run.",
            )
        if result.get("status") != "ok":
            error_type = result.get("error_type", "unknown")
            return VerificationResult(
                status="inconclusive",
                detail=f"Target could not be exercised by the SQLite harness ({error_type}).",
            )
        if result.get("control_saw_sentinel") is False and result.get("attack_saw_sentinel") is True:
            payload = "known-user' OR '1'='1"
            return VerificationResult(
                status="passed",
                detail=("Controlled SQLite replay returned a seeded sentinel row only for the "
                        "injected input; the baseline input did not return it."),
                verified_poc=(
                    f"SQLite 复验：调用 {candidate.file}:{candidate.line} 所在函数 "
                    f"{result.get('function', '<unknown>')}，"
                    f"输入 {result.get('input_name', '<unknown>')}={payload!r}；"
                    "返回了正常查询无法取得的哨兵行。"
                ),
            )
        if result.get("control_saw_sentinel") is True:
            return VerificationResult(
                status="failed",
                detail="The baseline query also returned the sentinel; the injection effect was not isolated.",
            )
        if result.get("attack_saw_sentinel") is False:
            return VerificationResult(
                status="failed",
                detail="The injected SQLite input did not return the seeded sentinel row.",
            )
        return VerificationResult(
            status="inconclusive",
            detail="SQLite verification result was missing the expected boolean observations.",
        )

    @classmethod
    def _candidate_function(cls, tree: ast.Module, line: int):
        functions = [node for node in tree.body
                     if isinstance(node, ast.FunctionDef)
                     and node.lineno <= line <= (node.end_lineno or node.lineno)]
        if len(functions) != 1:
            return None, None, set()
        function = functions[0]
        sink_calls = [node for node in cls._scope_nodes(function)
                      if isinstance(node, ast.Call) and node.lineno == line
                      and isinstance(node.func, ast.Attribute)
                      and node.func.attr == "execute"]
        for call in sink_calls:
            query = call.args[0] if call.args else next(
                (kw.value for kw in call.keywords if kw.arg in {"sql", "query"}), None,
            )
            if query is None:
                continue
            if isinstance(query, ast.Name):
                assignments = [node for node in cls._scope_nodes(function)
                               if isinstance(node, ast.Assign)
                               and node.lineno < call.lineno
                               and any(isinstance(target, ast.Name)
                                       and target.id == query.id for target in node.targets)]
                if not assignments:
                    continue
                query = max(assignments, key=lambda node: node.lineno).value
            if not isinstance(query, ast.JoinedStr):
                continue
            pieces = []
            names = set()
            valid = True
            for value in query.values:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    pieces.append(value.value)
                elif (isinstance(value, ast.FormattedValue)
                      and isinstance(value.value, ast.Name)
                      and value.format_spec is None):
                    names.add(value.value.id)
                    pieces.append(cls._MARKER)
                else:
                    valid = False
                    break
            if valid:
                return function, "".join(pieces), names
        return function, None, set()

    @staticmethod
    def _scope_nodes(function: ast.FunctionDef):
        stack = list(function.body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            yield node
            stack.extend(ast.iter_child_nodes(node))

    @classmethod
    def _projection_columns(cls, projection: str) -> list[str] | None:
        if projection == "*":
            return []
        columns = []
        for raw in projection.split(","):
            name = raw.strip().split(".")[-1].strip(" `\"")
            if not cls._IDENTIFIER.fullmatch(name):
                return None
            columns.append(name)
        return columns or None

    @classmethod
    def _parameter_kinds(cls, function: ast.FunctionDef, formatted_names: set[str]):
        args = function.args
        if args.posonlyargs or args.vararg or args.kwarg:
            return None
        if any(name in {"self", "cls"} for name in [arg.arg for arg in args.args]):
            return None
        parameters = [arg.arg for arg in args.args + args.kwonlyargs]
        connection_names = [name for name in parameters
                            if name.lower() in cls._CONNECTION_NAMES | cls._CURSOR_NAMES]
        if len(connection_names) != 1:
            return None
        input_names = formatted_names.intersection(parameters)
        if not input_names:
            # A local input() source is supported by replacing builtins.input.
            local_input_names = set()
            for node in cls._scope_nodes(function):
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    value = node.value
                    if cls._is_direct_input(value):
                        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                        for target in targets:
                            local_input_names.update(cls._target_names(target))
            if not formatted_names.intersection(local_input_names):
                return None

        positional = [arg.arg for arg in args.args]
        defaults = set(positional[len(positional) - len(args.defaults):]) if args.defaults else set()
        kinds = {}
        for name in parameters:
            if name == connection_names[0]:
                kinds[name] = "cursor" if name.lower() in cls._CURSOR_NAMES else "connection"
            elif name in input_names:
                kinds[name] = "payload"
            elif name in defaults or name in {
                    arg.arg for arg, default in zip(args.kwonlyargs, args.kw_defaults)
                    if default is not None}:
                kinds[name] = "omit"
            else:
                return None
        return kinds

    @classmethod
    def _input_reaches_function(cls, tree: ast.Module, function: ast.FunctionDef,
                                input_parameters: set[str]) -> bool:
        local_sources = cls._source_names(function)
        if input_parameters.intersection(local_sources):
            return True
        positional = [arg.arg for arg in function.args.args]
        for caller in tree.body:
            if not isinstance(caller, ast.FunctionDef) or caller is function:
                continue
            source_names = cls._source_names(caller)
            for node in cls._scope_nodes(caller):
                if not isinstance(node, ast.Call) or cls._call_name(node.func) != function.name:
                    continue
                passed = {name: node.args[index] for index, name in enumerate(positional)
                          if index < len(node.args)}
                passed.update({kw.arg: kw.value for kw in node.keywords if kw.arg})
                for name in input_parameters:
                    value = passed.get(name)
                    if value is not None and cls._is_source_expr(value, source_names):
                        return True
        return bool(input_parameters.intersection(local_sources))

    @classmethod
    def _is_entry_point(cls, tree: ast.Module, function: ast.FunctionDef) -> bool:
        """A module-level function no one calls is a library entry point.

        The course repositories ship handlers without callers; the caller is the
        consumer of the library, so its arguments are the untrusted inputs.
        """
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and cls._call_name(node.func) == function.name
                    and node.lineno != function.lineno):
                return False
        return True

    @classmethod
    def _source_names(cls, function: ast.FunctionDef) -> set[str]:
        names = set()
        for node in cls._scope_nodes(function):
            if isinstance(node, ast.Assign) and cls._is_source_expr(node.value):
                for target in node.targets:
                    names.update(cls._target_names(target))
            elif isinstance(node, ast.AnnAssign) and node.value is not None \
                    and cls._is_source_expr(node.value):
                names.update(cls._target_names(node.target))
        return names

    @classmethod
    def _is_direct_input(cls, node: ast.AST) -> bool:
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id == "input"

    @classmethod
    def _is_source_expr(cls, node: ast.AST, source_names: set[str] | None = None) -> bool:
        source_names = source_names or set()
        if isinstance(node, ast.Name):
            return node.id in source_names
        if isinstance(node, ast.Subscript):
            return isinstance(node.value, ast.Attribute) \
                and node.value.attr in cls._SOURCE_ACCESSORS
        if isinstance(node, ast.Call):
            if cls._is_direct_input(node):
                return True
            if isinstance(node.func, ast.Attribute):
                if node.func.attr in {"get_json", "getlist"}:
                    return True
                if node.func.attr == "get" and isinstance(node.func.value, ast.Attribute) \
                        and node.func.value.attr in cls._SOURCE_ACCESSORS:
                    return True
            return any(cls._is_source_expr(child, source_names) for child in node.args)
        return False

    @staticmethod
    def _call_name(node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        return None

    @classmethod
    def _target_names(cls, node: ast.AST) -> set[str]:
        if isinstance(node, ast.Name):
            return {node.id}
        if isinstance(node, (ast.Tuple, ast.List)):
            return set().union(*(cls._target_names(item) for item in node.elts))
        return set()

    _HARNESS = r'''import builtins
import contextlib
import importlib.util
import io
import json
import sqlite3
import sys

cfg = json.loads(__CONFIG_LITERAL__)
sentinel = cfg["sentinel"]

def contains_sentinel(value):
    if value == sentinel:
        return True
    if isinstance(value, dict):
        return any(contains_sentinel(k) or contains_sentinel(v) for k, v in value.items())
    if isinstance(value, (tuple, list, set)):
        return any(contains_sentinel(item) for item in value)
    return False

class Tracker:
    def __init__(self):
        self.sentinel_seen = False
    def observe(self, value):
        if contains_sentinel(value):
            self.sentinel_seen = True

class TrackedCursor:
    def __init__(self, cursor, tracker):
        self._cursor = cursor
        self._tracker = tracker
    def execute(self, *args, **kwargs):
        self._cursor.execute(*args, **kwargs)
        return self
    def executemany(self, *args, **kwargs):
        self._cursor.executemany(*args, **kwargs)
        return self
    def fetchall(self):
        rows = self._cursor.fetchall()
        self._tracker.observe(rows)
        return rows
    def fetchone(self):
        row = self._cursor.fetchone()
        self._tracker.observe(row)
        return row
    def fetchmany(self, *args, **kwargs):
        rows = self._cursor.fetchmany(*args, **kwargs)
        self._tracker.observe(rows)
        return rows
    def __iter__(self):
        for row in self._cursor:
            self._tracker.observe(row)
            yield row
    def __getattr__(self, name):
        return getattr(self._cursor, name)

class TrackedConnection:
    def __init__(self, connection, tracker):
        self._connection = connection
        self._tracker = tracker
    def cursor(self, *args, **kwargs):
        return TrackedCursor(self._connection.cursor(*args, **kwargs), self._tracker)
    def execute(self, *args, **kwargs):
        return self.cursor().execute(*args, **kwargs)
    def executemany(self, *args, **kwargs):
        return self.cursor().executemany(*args, **kwargs)
    def __getattr__(self, name):
        return getattr(self._connection, name)

def run_once(module, value):
    raw = sqlite3.connect(":memory:")
    table = '"' + cfg["table"] + '"'
    cols = cfg["columns"]
    declarations = ", ".join('"' + col + '" TEXT' for col in cols)
    raw.execute("CREATE TABLE " + table + " (" + declarations + ")")
    placeholders = ", ".join("?" for _ in cols)
    names = ", ".join('"' + col + '"' for col in cols)
    insert = "INSERT INTO " + table + " (" + names + ") VALUES (" + placeholders + ")"
    normal = ["ordinary-value" for _ in cols]
    normal[cols.index(cfg["where_column"])] = "known-user"
    raw.execute(insert, normal)
    raw.execute(insert, [sentinel for _ in cols])
    tracker = Tracker()
    connection = TrackedConnection(raw, tracker)
    kwargs = {}
    for name, kind in cfg["parameters"].items():
        if kind == "connection":
            kwargs[name] = connection
        elif kind == "cursor":
            kwargs[name] = connection.cursor()
        elif kind == "payload":
            kwargs[name] = value
    previous_input = builtins.input
    builtins.input = lambda *args, **kwargs: value
    try:
        getattr(module, cfg["function"])(**kwargs)
    finally:
        builtins.input = previous_input
        raw.close()
    return tracker.sentinel_seen

try:
    target_path = "/target/" + cfg["file"]
    spec = importlib.util.spec_from_file_location("audit_target_module", target_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("module_load_failed")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        spec.loader.exec_module(module)
        control_seen = run_once(module, cfg["control_payload"])
        attack_seen = run_once(module, cfg["payload"])
    result = {"nonce": cfg["nonce"], "status": "ok",
              "function": cfg["function"], "input_name": cfg["input_name"],
              "control_saw_sentinel": control_seen,
              "attack_saw_sentinel": attack_seen}
except BaseException as exc:
    result = {"nonce": cfg["nonce"], "status": "error",
              "error_type": type(exc).__name__}
print("__AUDIT_SQLI_RESULT__" + json.dumps(result, separators=(",", ":")))
'''


class UnavailableSandbox:
    def run(self, repo: Path, candidate: Candidate, poc: PocSpec) -> VerificationResult:
        return VerificationResult(
            status="unavailable",
            detail="No isolated runner is configured; no PoC code was executed.",
        )


class DockerSandboxRunner:
    """Run verification code in Docker without network or repo write access.

    The image must already exist locally. Docker is never asked to pull an image
    during an audit. With an oracle, only its trusted harness is run; without
    one, model-provided PoC code may run but can never establish ``passed``.
    """

    _IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")

    def __init__(self, *, image: str = "python:3.12-slim",
                 docker_executable: str | None = None,
                 oracle: PocOracle | None = None,
                 max_code_bytes: int = 64_000,
                 max_output_bytes: int = 8_000):
        if not self._IMAGE_RE.fullmatch(image):
            raise ValueError("image must be a Docker image reference, not command arguments")
        if max_code_bytes < 1 or max_output_bytes < 1:
            raise ValueError("sandbox byte limits must be positive")
        self.image = image
        self.docker_executable = docker_executable
        self.oracle = oracle
        self.max_code_bytes = max_code_bytes
        self.max_output_bytes = max_output_bytes

    @staticmethod
    def _unavailable(detail: str) -> VerificationResult:
        return VerificationResult(status="unavailable", detail=detail)

    def _docker(self) -> str | None:
        if self.docker_executable:
            return self.docker_executable
        return shutil.which("docker")

    def _image_available(self, docker: str) -> bool:
        try:
            result = subprocess.run(
                [docker, "image", "inspect", self.image],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0

    def _command(self, docker: str, repo: Path, name: str) -> list[str]:
        mount = f"type=bind,source={repo},target=/target,readonly"
        return [
            docker, "run", "--rm", "--interactive", "--pull=never", "--name", name,
            "--network=none", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=32",
            "--memory=256m", "--memory-swap=256m", "--cpus=1",
            "--user=65534:65534", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
            "--mount", mount, "--workdir", "/target",
            "--env", "PYTHONDONTWRITEBYTECODE=1",
            "--env", "PYTHONUNBUFFERED=1",
            self.image, "python", "-",
        ]

    @staticmethod
    def _drain(stream, captured: bytearray, limit: int, truncated: list[bool]) -> None:
        while True:
            block = stream.read(4096)
            if not block:
                return
            remaining = limit - len(captured)
            if remaining > 0:
                captured.extend(block[:remaining])
            if len(block) > remaining:
                truncated[0] = True

    def _execute(self, docker: str, repo: Path, source: str,
                 timeout_seconds: int) -> PocObservation:
        name = f"audit-poc-{uuid4().hex}"
        command = self._command(docker, repo, name)
        started = time.monotonic()
        process: subprocess.Popen[bytes] | None = None
        stdout = bytearray()
        stderr = bytearray()
        stdout_truncated = [False]
        stderr_truncated = [False]
        timed_out = False
        returncode: int | None = None
        readers: list[threading.Thread] = []
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert process.stdin is not None
            assert process.stdout is not None
            assert process.stderr is not None
            readers = [
                threading.Thread(target=self._drain,
                                 args=(process.stdout, stdout, self.max_output_bytes,
                                       stdout_truncated),
                                 daemon=True),
                threading.Thread(target=self._drain,
                                 args=(process.stderr, stderr, self.max_output_bytes,
                                       stderr_truncated),
                                 daemon=True),
            ]
            for reader in readers:
                reader.start()

            try:
                process.stdin.write(source.encode("utf-8"))
                process.stdin.close()
            except BrokenPipeError:
                # The container may have rejected startup; keep its real status.
                pass

            try:
                returncode = process.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                process.kill()
                try:
                    returncode = process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    returncode = None
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            # A killed Docker client can leave its container running; remove the
            # named container explicitly. The command has no repo/host writes.
            try:
                subprocess.run(
                    [docker, "rm", "--force", name], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=5, check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
            for reader in readers:
                reader.join(timeout=1)

        elapsed = time.monotonic() - started
        return PocObservation(
            returncode=returncode,
            stdout=stdout.decode("utf-8", errors="replace"),
            stderr=stderr.decode("utf-8", errors="replace"),
            stdout_truncated=stdout_truncated[0],
            stderr_truncated=stderr_truncated[0],
            timed_out=timed_out,
            duration_seconds=elapsed,
        )

    def run(self, repo: Path, candidate: Candidate, poc: PocSpec) -> VerificationResult:
        try:
            target = repo.resolve(strict=True)
        except (OSError, RuntimeError):
            return self._unavailable("Target repository path does not exist.")
        if not target.is_dir():
            return self._unavailable("Target repository path is not a directory.")
        if "," in str(target):
            return self._unavailable("Docker bind mounts do not support commas in the repository path.")
        if self.oracle is None and len(poc.code.encode("utf-8")) > self.max_code_bytes:
            return VerificationResult(
                status="inconclusive",
                detail=f"PoC exceeds the {self.max_code_bytes}-byte execution limit.",
            )

        plan = None
        source = poc.code
        if self.oracle is not None:
            try:
                plan = self.oracle.prepare(target, candidate, poc)
            except Exception as exc:
                return VerificationResult(
                    status="inconclusive",
                    detail=f"Independent PoC plan could not be prepared: {type(exc).__name__}.",
                )
            if plan is None:
                return VerificationResult(
                    status="inconclusive",
                    detail=("No independent effect oracle is configured for this CWE; "
                            "the generated PoC was not executed by the trusted harness."),
                )
            source = plan.source
            if len(source.encode("utf-8")) > self.max_code_bytes:
                return VerificationResult(
                    status="inconclusive",
                    detail=f"Trusted verification harness exceeds the {self.max_code_bytes}-byte limit.",
                )

        docker = self._docker()
        if not docker:
            return self._unavailable("Docker CLI is not installed; no PoC code was executed.")
        if not self._image_available(docker):
            return self._unavailable(
                f"Docker is unavailable or image {self.image!r} is not cached locally; no image was pulled."
            )

        try:
            observation = self._execute(docker, target, source, poc.timeout_seconds)
        except OSError as exc:
            return self._unavailable(f"Could not start the Docker runner: {type(exc).__name__}.")

        if observation.timed_out:
            return VerificationResult(
                status="inconclusive",
                detail=f"PoC exceeded {poc.timeout_seconds}s and the container was stopped.",
            )

        if self.oracle is None or plan is None:
            suffix = "" if observation.returncode == 0 else f" Exit code: {observation.returncode}."
            return VerificationResult(
                status="inconclusive",
                detail=("PoC ran in the restricted container, but no independent effect oracle is "
                        f"configured; its output is not accepted as proof.{suffix}"),
            )

        try:
            result = self.oracle.verify(target, candidate, poc, plan, observation)
        except Exception as exc:
            return VerificationResult(
                status="inconclusive",
                detail=f"Independent PoC oracle failed: {type(exc).__name__}.",
            )
        return result


def sandbox_from_env() -> SandboxRunner:
    """Choose a backend explicitly; ordinary audits never execute PoC code."""
    backend = os.environ.get("AUDIT_POC_BACKEND", "unavailable").strip().lower()
    if backend in {"", "none", "unavailable"}:
        return UnavailableSandbox()
    if backend == "docker":
        return DockerSandboxRunner(
            image=os.environ.get("AUDIT_POC_DOCKER_IMAGE", "python:3.12-slim"),
            oracle=SQLiteInjectionOracle(),
        )
    raise ValueError("AUDIT_POC_BACKEND must be unavailable or docker")


def submission_sandbox() -> SandboxRunner:
    """Backend used by the graded ``detect()`` entry point.

    An explicit ``AUDIT_POC_BACKEND`` always wins. Otherwise the entry point uses
    the locked-down Docker runner when the CLI is present, so a submitted run
    still verifies what it can; without Docker it degrades to unavailable
    rather than executing anything on the host.
    """
    configured = os.environ.get("AUDIT_POC_BACKEND")
    if configured is not None:
        return sandbox_from_env()
    if shutil.which("docker"):
        return DockerSandboxRunner(
            image=os.environ.get("AUDIT_POC_DOCKER_IMAGE", "python:3.12-slim"),
            oracle=SQLiteInjectionOracle(),
        )
    return UnavailableSandbox()
