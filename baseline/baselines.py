"""Baseline implementations used for comparison and ablation.

B1 keyword grep: literal keyword -> CWE mapping per line, no dedup/context.
B2 Semgrep-only: the project's Semgrep rules reported as-is, no LLM review or PoC.

Both are scored by the teacher's ``evaluate.py`` (see ``scripts/run_ablation.py``).
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from audit_agent.benchmark import _parse_results
from audit_agent.semgrep_utils import find_semgrep_executable

KEYWORDS = [
    ("pickle.loads", "CWE-502"),
    ("os.path.join(BASE_DIR", "CWE-22"),
    ("shell=True", "CWE-78"),
    ("urlopen(", "CWE-918"),
    ("DEFAULT_SIGNING_KEY", "CWE-798"),
    (".execute(", "CWE-89"),
    ("<div", "CWE-79"),
]

NO_POC_EVIDENCE = "静态基线：仅规则命中，未生成可执行 PoC。"


def severity_for(cwe: str) -> str:
    return "critical" if cwe in {"CWE-78", "CWE-502"} else "high"


def keyword_predictions(repos_dir: Path, annotations: list[dict]) -> list[dict]:
    rows = []
    for row in annotations:
        repo = repos_dir / row["repo_id"]
        t0 = time.time()
        preds = []
        for f in sorted(repo.rglob("*.py")):
            rel = f.relative_to(repo).as_posix()
            text = f.read_text(encoding="utf-8", errors="replace")
            for i, line in enumerate(text.splitlines(), 1):
                for kw, cwe in KEYWORDS:
                    if kw in line:
                        preds.append({
                            "file": rel, "line": i, "cwe": cwe, "severity": severity_for(cwe),
                            "evidence": f"关键词基线：第 {i} 行命中 `{kw}`（无上下文判断）",
                            "poc": NO_POC_EVIDENCE,
                        })
                        break
        rows.append({"repo_id": row["repo_id"], "predictions": preds, "steps": 1,
                     "total_tokens": 0, "latency_s": round(time.time() - t0, 3)})
    return rows


def semgrep_predictions(repos_dir: Path, annotations: list[dict], rules_path: Path) -> list[dict]:
    project_root = Path(__file__).resolve().parents[1]
    exe = find_semgrep_executable(project_root=project_root)
    if not exe:
        raise RuntimeError('Semgrep 不可用：请先 pip install -e ".[scanner]"，并确保 semgrep 在 PATH 或项目 .venv 中')
    rows = []
    for row in annotations:
        repo = (repos_dir / row["repo_id"]).resolve()
        t0 = time.time()
        proc = subprocess.run(
            [exe, "scan", "--config", str(rules_path), "--json", "--metrics=off",
             "--disable-version-check", "--no-git-ignore", str(repo)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Semgrep 失败（{proc.returncode}）: {proc.stderr[:800]}")
        data = json.loads(proc.stdout)
        records, _ = _parse_results(data, repo, repo)
        preds = []
        for rec in records:
            cwe = rec["cwe"]
            preds.append({
                "file": rec["file"], "line": rec["line"], "cwe": cwe, "severity": severity_for(cwe),
                "evidence": f"Semgrep 规则 {rec.get('rule_id')}：{rec.get('message', '')}"[:400],
                "poc": NO_POC_EVIDENCE,
            })
        rows.append({"repo_id": row["repo_id"], "predictions": preds, "steps": 1,
                     "total_tokens": 0, "latency_s": round(time.time() - t0, 3)})
    return rows
