"""Append-only execution events, not private model chain-of-thought."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from audit_agent.schemas import AuditConfig, Metrics


class BudgetExceeded(RuntimeError):
    pass


class Budget:
    def __init__(self, config: AuditConfig):
        self.config = config
        self.started = perf_counter()
        self.calls = 0
        self.tokens = 0

    def check(self) -> None:
        if perf_counter() - self.started > self.config.max_seconds:
            raise BudgetExceeded("Wall-time budget exceeded")
        if self.tokens > self.config.max_tokens:
            raise BudgetExceeded("Token budget exceeded")

    def before_tool(self) -> None:
        self.check()
        if self.calls >= self.config.max_tool_calls:
            raise BudgetExceeded("Tool-call budget exceeded")
        self.calls += 1

    def record_tokens(self, input_tokens: int, output_tokens: int) -> None:
        if min(input_tokens, output_tokens) < 0:
            raise ValueError("Token usage must not be negative")
        self.tokens += input_tokens + output_tokens
        self.check()

    def remaining_seconds(self) -> float:
        self.check()
        return max(0.001, self.config.max_seconds - (perf_counter() - self.started))

    def snapshot(self) -> Metrics:
        return Metrics(tool_calls=self.calls, total_tokens=self.tokens,
                       duration_seconds=round(perf_counter() - self.started, 4))


class TraceWriter:
    def __init__(self, path: Path):
        configured_path = os.environ.get("VULN_TRACE_PATH")
        if configured_path:
            path = Path(configured_path)
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.sequence = 0

    _EVENT_INTENT = {
        "start": "开始审计该仓库。",
        "finish": "审计流程结束，写入运行结果。",
        "failure": "运行失败，记录失败类型。",
    }

    def emit(self, event: str, **data: Any) -> None:
        self.sequence += 1
        data.setdefault("thought", self._EVENT_INTENT.get(event, ""))
        row = {"step": self.sequence, "timestamp": datetime.now(timezone.utc).isoformat(),
               "event": event, **data}
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
