"""Person A owns the LangGraph workflow and model-driven transitions."""

from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from audit_agent.pocgen import build_poc
from audit_agent.reviewer import Reviewer
from audit_agent.schemas import (Candidate, Finding, PocSpec, ReviewDecision,
                                 VerificationResult)
from audit_agent.tools import AuditTools


class AuditState(TypedDict, total=False):
    files: list[str]
    candidates: list[Candidate]
    reviews: list[ReviewDecision]
    verifications: dict[str, VerificationResult]
    pocs: dict[str, PocSpec]
    findings: list[Finding]
    limitations: list[str]
    blocking: list[str]


def build_graph(tools: AuditTools, reviewer: Reviewer, mode: str):
    def note(phase: str, rationale: str) -> None:
        tools.budget.check()
        tools.trace.emit("decision", phase=phase, rationale=rationale, thought=rationale)

    def inventory(state: AuditState) -> dict:
        note("inventory", "建立 Python 文件清单；仓库内容仅作为待审计数据。")
        return {"files": tools.list_dir()}

    def scan(state: AuditState) -> dict:
        note("scan", "静态扫描只生成候选，不直接形成漏洞报告。")
        if mode == "demo":
            # Explicit deterministic demo, no false claim of Semgrep/model execution.
            hits = tools.grep("execute")
            candidates = [Candidate(candidate_id=f"demo-{i}", file=h["file"], line=h["line"],
                                    cwe="CWE-89", source="demo-literal-search",
                                    message="演示候选：出现 execute，尚未判断是否 SQL 注入。")
                          for i, h in enumerate(hits)]
            return {"candidates": candidates,
                    "limitations": ["演示模式未运行 Semgrep、LLM 或 PoC，不能用于正式评测。"]}
        scanned = tools.run_semgrep()
        limitations: list[str] = []
        blocking: list[str] = []
        if scanned["status"] == "unavailable":
            blocking.append("Static scanner unavailable; the repository was not scanned.")
        elif scanned["status"] == "partial":
            limitations.append(
                f"Static scan reported {len(scanned.get('errors', []))} file-level errors; "
                "those files are not covered by rule-based candidates."
            )
        merged = (f" Static candidates merge {scanned['duplicates_collapsed']} duplicate rule hits."
                  if scanned.get("duplicates_collapsed") else "")
        limitations.append(
            "Rule-based candidates cover seven CWE classes only; candidates outside those "
            "rules are not discovered by this pipeline." + merged
        )
        return {"candidates": [Candidate(**c) for c in scanned["candidates"]],
                "limitations": limitations, "blocking": blocking}

    def review(state: AuditState) -> dict:
        note("review", "逐候选读取上下文；区分排除、证据不足和待验证。")
        decisions = []
        for candidate in state["candidates"]:
            tools.budget.check()
            decision = reviewer.review(candidate, tools)
            tools.budget.check()
            if decision.candidate_id != candidate.candidate_id:
                raise ValueError("Reviewer returned a different candidate_id")
            tools.trace.emit("review", **decision.model_dump())
            decisions.append(decision)
        return {"reviews": decisions}

    def verify(state: AuditState) -> dict:
        note("verify", "为待验证候选生成自包含 PoC；没有隔离执行结果就不声称已验证。")
        results: dict[str, VerificationResult] = {}
        pocs: dict[str, PocSpec] = {}
        by_id = {candidate.candidate_id: candidate for candidate in state["candidates"]}
        for decision in state["reviews"]:
            if decision.verdict != "needs_verification":
                continue
            candidate = by_id.get(decision.candidate_id)
            if candidate is None:
                raise ValueError("Review decision refers to an unknown candidate")
            if mode == "demo":
                results[decision.candidate_id] = VerificationResult(
                    status="unavailable", detail="Demo never executes PoCs.")
                continue
            poc = decision.poc or build_poc(tools.repo, candidate)
            if poc is None:
                results[decision.candidate_id] = VerificationResult(
                    status="inconclusive", detail="No self-contained PoC could be generated.")
                continue
            pocs[decision.candidate_id] = poc
            results[decision.candidate_id] = tools.run_poc(candidate, poc)
        return {"verifications": results, "pocs": pocs}

    def report(state: AuditState) -> dict:
        note("report", "报告模型复核确认的候选，并标注隔离验证是否取得可核验效果。")
        by_id = {c.candidate_id: c for c in state["candidates"]}
        findings = []
        limitations = list(state["limitations"])
        confirmed = 0
        verified = 0
        for decision in state["reviews"]:
            if decision.verdict != "needs_verification":
                continue
            candidate = by_id[decision.candidate_id]
            outcome = state["verifications"].get(decision.candidate_id)
            poc = state["pocs"].get(decision.candidate_id)
            if mode == "demo" or poc is None:
                continue
            confirmed += 1
            if outcome is not None and outcome.status == "passed":
                verified += 1
            findings.append(Finding(
                file=candidate.file, line=candidate.line, cwe=candidate.cwe,
                severity=decision.severity,
                evidence=decision.evidence or decision.rationale or candidate.message,
                poc=poc.code,
            ))
        if confirmed:
            limitations.append(
                f"{verified}/{confirmed} reported candidates reproduced an isolated effect; "
                "the rest are reported on review evidence with an executable PoC attached."
            )
        unresolved = [d.candidate_id for d in state["reviews"] if d.verdict == "inconclusive"]
        if unresolved:
            limitations.append(
                f"{len(unresolved)} candidate(s) remained inconclusive and are not reported: "
                + ", ".join(unresolved[:5])
            )
        return {"findings": findings, "limitations": limitations}

    graph = StateGraph(AuditState)
    for name, node in [("inventory", inventory), ("scan", scan), ("review", review),
                       ("verify", verify), ("report", report)]:
        graph.add_node(name, node)
    stages = [START, "inventory", "scan", "review", "verify", "report", END]
    for source, target in zip(stages, stages[1:]):
        graph.add_edge(source, target)
    return graph.compile()
