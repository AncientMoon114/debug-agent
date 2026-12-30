"""Public teacher-set static diagnostics; never represents verified Agent results."""
import json
import argparse
import importlib.util
from pathlib import Path
from audit_agent.schemas import AuditConfig
from audit_agent.tools import AuditTools
from audit_agent.sandbox import UnavailableSandbox
from audit_agent.trace import Budget, TraceWriter


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--review', action='store_true')
    parser.add_argument('--split', choices=('train', 'val', 'both'), default='both')
    args = parser.parse_args()
    reviewer = None
    if args.review:
        from audit_agent.reviewer import ECNUReviewer
        reviewer = ECNUReviewer.from_env()
    root = Path(__file__).resolve().parents[2]
    package = root / 'teacher_eval/vuln-agent-eval-student'
    spec = importlib.util.spec_from_file_location('teacher_evaluator', package / 'evaluate.py')
    evaluator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(evaluator)
    output = root / ('artifacts/teacher_reviewed' if args.review else 'artifacts/teacher_static')
    output.mkdir(parents=True, exist_ok=True)
    for split in (('train', 'val') if args.split == 'both' else (args.split,)):
        rows, failures = [], []
        for repo in sorted((package / 'public' / split / 'repos').iterdir()):
            if not repo.is_dir():
                continue
            config = AuditConfig(rules_path=str(root / 'rules/python-security.yml'))
            tools = AuditTools(repo, config, Budget(config), TraceWriter(output / split / repo.name / 'trace.jsonl'), UnavailableSandbox())
            try:
                scan = tools.run_semgrep()
                if scan['status'] != 'completed':
                    failures.append({'repo_id': repo.name, 'status': scan['status']})
                candidates = scan['candidates']
                if reviewer:
                    from audit_agent.schemas import Candidate
                    decisions = [reviewer.review(Candidate(**c), tools) for c in candidates]
                    (output / split / repo.name / 'reviews.json').write_text(json.dumps([d.model_dump() for d in decisions], ensure_ascii=False, indent=2), encoding='utf-8')
                    candidates = [c for c, d in zip(candidates, decisions) if d.verdict == 'needs_verification']
                predictions = [{**{k: c[k] for k in ('file', 'line', 'cwe')}, 'severity': 'medium', 'evidence': c['message'], 'poc': 'Not executed: static candidate only.'} for c in candidates]
            except Exception as exc:
                failures.append({'repo_id': repo.name, 'error': str(exc)})
                predictions = []
            rows.append({'repo_id': repo.name, 'predictions': predictions})
            # Checkpoint so a model interruption does not discard completed repositories.
            (output / f'{split}_checkpoint.json').write_text(json.dumps({'completed': rows, 'failures': failures}, ensure_ascii=False, indent=2), encoding='utf-8')
            print(split, repo.name, len(predictions), flush=True)
        predictions_path = output / f'{split}_predictions.jsonl'
        predictions_path.write_text(''.join(json.dumps(r, ensure_ascii=False)+'\n' for r in rows), encoding='utf-8')
        report = {'scope': 'Model-reviewed candidates; PoC unverified.' if args.review else 'Static candidates only; no LLM review or PoC verification.', 'failures': failures, 'complete': not failures, 'metrics': evaluator.evaluate(package / 'public' / split / 'annotations.jsonl', predictions_path, None)}
        (output / f'{split}_report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        print(json.dumps(report, ensure_ascii=False), flush=True)

if __name__ == '__main__':
    main()
