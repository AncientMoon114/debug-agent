"""Public APIs; incomplete execution must not masquerade as a clean audit."""

from pathlib import Path
from uuid import uuid4

from audit_agent.graph import build_graph
from audit_agent.reviewer import DemoReviewer, ECNUReviewer, Reviewer
from audit_agent.sandbox import SandboxRunner, sandbox_from_env, submission_sandbox
from audit_agent.schemas import AuditConfig, AuditResult
from audit_agent.tools import AuditTools
from audit_agent.trace import Budget, TraceWriter


class IntegrationRequired(RuntimeError):
    pass


class AuditIncomplete(RuntimeError):
    pass


def run_audit(repo_path: str, *, mode: str = "audit", config: AuditConfig | None = None,
              reviewer: Reviewer | None = None, sandbox: SandboxRunner | None = None) -> AuditResult:
    if mode not in {"audit", "demo"}:
        raise ValueError("mode must be audit or demo")
    repo = Path(repo_path).resolve(strict=True)
    if not repo.is_dir():
        raise ValueError("repo_path must be a directory")
    config = config or AuditConfig()
    run_id = uuid4().hex
    output = Path(config.output_dir).resolve() / run_id
    # Never write execution artifacts into the untrusted target repository.
    if output.is_relative_to(repo):
        raise ValueError("output_dir must be outside the target repository")
    trace = TraceWriter(output / "trace.jsonl")
    output.mkdir(parents=True, exist_ok=True)
    budget = Budget(config)
    trace.emit("start", run_id=run_id, repo_path=str(repo), mode=mode,
               config=config.model_dump())
    try:
        if mode == "audit" and reviewer is None:
            try:
                reviewer = ECNUReviewer.from_env()
            except Exception as exc:
                raise IntegrationRequired(str(exc)) from exc
        active_sandbox = sandbox if sandbox is not None else sandbox_from_env()
        tools = AuditTools(repo, config, budget, trace, active_sandbox)
        active_reviewer = reviewer if reviewer is not None else DemoReviewer()
        state = build_graph(tools, active_reviewer, mode).invoke({})
        blocking = list(state.get("blocking", []))
        limitations = list(state.get("limitations", []))
        if mode == "demo":
            status = "demo"
        else:
            status = "incomplete" if blocking else "completed"
        result = AuditResult(
            run_id=run_id, repo_path=str(repo), mode=mode,
            status=status,
            findings=state["findings"], candidates=state["candidates"], reviews=state["reviews"],
            verifications=state["verifications"], metrics=budget.snapshot(),
            limitations=[*limitations, *blocking], trace_path=str(trace.path),
        )
    except Exception as exc:
        trace.emit("failure", error_type=type(exc).__name__, detail=str(exc))
        failed = AuditResult(run_id=run_id, repo_path=str(repo), mode=mode, status="failed",
                             metrics=budget.snapshot(), limitations=[str(exc)], trace_path=str(trace.path))
        (output / "result.json").write_text(failed.model_dump_json(indent=2), encoding="utf-8")
        raise
    trace.emit("finish", status=result.status, metrics=result.metrics.model_dump(),
               finding_count=len(result.findings))
    (output / "result.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
    return result


def detect(repo_path: str) -> list[dict]:
    """Teacher contract: return findings, or raise when the audit could not run."""
    result = run_audit(repo_path, sandbox=submission_sandbox())
    if result.status != "completed":
        raise AuditIncomplete("Audit is incomplete; inspect result.json and trace.jsonl")
    return [finding.model_dump() for finding in result.findings]
