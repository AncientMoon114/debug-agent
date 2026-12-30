"""Person B owns bounded, logged tools. Repository contents are untrusted data."""

import json
import os
import subprocess
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable

from audit_agent.sandbox import SandboxRunner
from audit_agent.schemas import AuditConfig, Candidate, PocSpec, VerificationResult
from audit_agent.semgrep_utils import find_semgrep_executable, group_overlapping_findings
from audit_agent.trace import Budget, TraceWriter


class AuditTools:
    _TOOL_INTENT = {
        "list_dir": "列出仓库内的 Python 文件，确定本次审计的范围。",
        "read_file": "读取候选附近的代码，确认输入来源与是否存在防护。",
        "grep": "在仓库内做字面搜索，定位相关调用点。",
        "run_semgrep": "运行本地静态规则，生成需要复核的候选。",
        "run_poc": "在隔离容器中执行 PoC，核验是否产生可验证的实际效果。",
    }

    def __init__(self, repo: Path, config: AuditConfig, budget: Budget,
                 trace: TraceWriter, sandbox: SandboxRunner):
        self.repo = repo.resolve(strict=True)
        self.config, self.budget, self.trace, self.sandbox = config, budget, trace, sandbox

    def _call(self, action: str, arguments: dict, operation: Callable[[], Any]) -> Any:
        try:
            self.budget.before_tool()
            result = operation()
            serializable = result.model_dump() if hasattr(result, "model_dump") else result
            self.trace.emit("tool", action=action, arguments=arguments,
                            thought=self._TOOL_INTENT.get(action, ""),
                            observation=serializable, status="ok")
            self.budget.check()
            return result
        except Exception as exc:
            self.trace.emit("tool_error", action=action, arguments=arguments,
                            observation={"type": type(exc).__name__, "message": str(exc)})
            raise

    def _path(self, relative: str) -> Path:
        posix = PurePosixPath(relative)
        if (not relative or "\\" in relative or posix.is_absolute()
                or PureWindowsPath(relative).drive or ".." in posix.parts):
            raise ValueError("Only relative paths within the repository are allowed")
        path = (self.repo / relative).resolve(strict=True)
        if not path.is_relative_to(self.repo):
            raise ValueError("Resolved path escapes the repository")
        return path

    def _files(self) -> list[str]:
        result = []
        excluded = {".git", ".venv", "venv", "node_modules", "__pycache__", "artifacts"}
        for base, dirs, files in os.walk(self.repo, followlinks=False):
            self.budget.check()
            dirs[:] = sorted(d for d in dirs if d not in excluded
                             and not (Path(base) / d).is_symlink()
                             and (Path(base) / d).resolve().is_relative_to(self.repo))
            for name in sorted(files):
                path = Path(base) / name
                if path.suffix != ".py":
                    continue
                relative = path.relative_to(self.repo).as_posix()
                self._path(relative)  # Reject file symlinks to outside the repository.
                result.append(relative)
                if len(result) > self.config.max_files:
                    raise ValueError("Repository exceeds max_files; refusing truncated coverage")
        return result

    def _text(self, relative: str) -> str:
        path = self._path(relative)
        if not path.is_file():
            raise ValueError("Expected a regular file")
        with path.open("rb") as stream:
            raw = stream.read(self.config.max_file_bytes + 1)
        if len(raw) > self.config.max_file_bytes:
            raise ValueError("File exceeds max_file_bytes")
        return raw.decode("utf-8-sig")

    def list_dir(self) -> list[str]:
        """Return a bounded Python source inventory, with repository-relative paths."""
        return self._call("list_dir", {}, self._files)

    def read_file(self, file: str, start: int = 1, end: int = 200) -> dict:
        def read() -> dict:
            if start < 1 or end < start or end - start >= 200:
                raise ValueError("Read 1..200 lines using positive inclusive bounds")
            lines = self._text(file).splitlines()
            return {"file": file, "start": start, "total_lines": len(lines),
                    "lines": [{"line": n + 1, "text": lines[n]}
                              for n in range(start - 1, min(end, len(lines)))]}
        return self._call("read_file", {"file": file, "start": start, "end": end}, read)

    def grep(self, needle: str) -> list[dict]:
        """Literal search avoids executing repository code or unbounded regexes."""
        def search() -> list[dict]:
            if not needle or len(needle) > 200:
                raise ValueError("needle must contain 1..200 characters")
            matches = []
            for file in self._files():
                self.budget.check()
                for line, text in enumerate(self._text(file).splitlines(), 1):
                    if needle in text:
                        matches.append({"file": file, "line": line, "text": text})
                        if len(matches) > 200:
                            raise ValueError("Search has more than 200 matches; narrow the query")
            return matches
        return self._call("grep", {"needle": needle}, search)

    def run_semgrep(self) -> dict:
        def scan() -> dict:
            executable = find_semgrep_executable(project_root=Path(__file__).resolve().parents[2])
            if not executable:
                return {"status": "unavailable", "candidates": [],
                        "detail": "Semgrep is not installed; missing scan is not a clean result."}
            rules = Path(self.config.rules_path).resolve(strict=True)
            completed = subprocess.run(
                [executable, "scan", "--config", str(rules), "--json", "--metrics=off",
                 "--disable-version-check", "--no-git-ignore", str(self.repo)],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=self.budget.remaining_seconds(), check=False,
            )
            if completed.returncode != 0:
                raise RuntimeError(f"Semgrep failed ({completed.returncode}): {completed.stderr[:2000]}")
            data = json.loads(completed.stdout)
            records = []
            for finding in data.get("results", []):
                raw_path = Path(finding["path"])
                path = raw_path if raw_path.is_absolute() else self.repo / raw_path
                relative = path.resolve(strict=True).relative_to(self.repo).as_posix()
                start = finding["start"]["line"]
                end = finding.get("end", finding["start"])["line"]
                records.append({
                    "file": relative,
                    "line": start,
                    "cwe": finding["extra"]["metadata"]["cwe"],
                    "source": "semgrep",
                    "message": finding["extra"]["message"],
                    "_span_start": start,
                    "_span_end": end,
                })
            groups = group_overlapping_findings(records)
            candidates = []
            for index, group in enumerate(groups):
                representative = group[0]
                message = representative["message"]
                if len(group) > 1:
                    message += f" ({len(group)} overlapping Semgrep rules merged)"
                candidates.append({
                    "candidate_id": f"semgrep-{index}",
                    "file": representative["file"],
                    "line": representative["line"],
                    "cwe": representative["cwe"],
                    "source": representative["source"],
                    "message": message,
                })
            duplicates_collapsed = sum(len(group) - 1 for group in groups)
            return {"status": "partial" if data.get("errors") else "completed",
                    "candidates": candidates, "errors": data.get("errors", []),
                    "duplicates_collapsed": duplicates_collapsed}
        return self._call("run_semgrep", {"rules": self.config.rules_path}, scan)

    def run_poc(self, candidate: Candidate, poc: PocSpec) -> VerificationResult:
        # Only an injected isolated runner may execute it. Never use host exec/eval.
        arguments = {"candidate": candidate.model_dump(), "poc": poc.model_dump()}
        return self._call(
            "run_poc", arguments,
            lambda: self.sandbox.run(self.repo, candidate, poc),
        )
