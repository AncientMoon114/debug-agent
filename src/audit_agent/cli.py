"""Console interface: JSON results on stdout; failures on stderr."""

import argparse
import json
import sys

from audit_agent.api import run_audit
from audit_agent.schemas import AuditConfig


def main() -> int:
    parser = argparse.ArgumentParser(description="Python repository audit scaffold")
    parser.add_argument("repo_path")
    parser.add_argument("--mode", choices=["audit", "demo"], default="audit")
    parser.add_argument("--output-dir", default="artifacts/runs")
    parser.add_argument("--max-tool-calls", type=int, default=25)
    args = parser.parse_args()
    try:
        result = run_audit(args.repo_path, mode=args.mode, config=AuditConfig(
            output_dir=args.output_dir, max_tool_calls=args.max_tool_calls))
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": type(exc).__name__, "detail": str(exc)},
                         ensure_ascii=False), file=sys.stderr)
        return 1
    print(result.model_dump_json(indent=2))
    return 0 if result.status in {"completed", "demo"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
