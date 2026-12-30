"""Optional, explicit ChatECNU smoke test; never runs automatically."""

import json
import sys

from audit_agent.reviewer import ECNUReviewer


def main() -> int:
    try:
        reviewer = ECNUReviewer.from_env()
        response = reviewer.client.chat.completions.create(
            model=reviewer.model,
            messages=[
                {"role": "system", "content": "Reply with one short Chinese greeting."},
                {"role": "user", "content": "请回复：模型连接正常"},
            ],
            temperature=0,
            max_tokens=32,
        )
    except Exception as exc:
        # Do not print exception bodies or request headers: keep credentials private.
        print(json.dumps({"ok": False, "error_type": type(exc).__name__,
                          "http_status": getattr(exc, "status_code", None)}, ensure_ascii=False),
              file=sys.stderr)
        return 1

    message = response.choices[0].message.content or ""
    usage = response.usage
    print(json.dumps({
        "ok": True,
        "model": reviewer.model,
        "reply": message[:200],
        "prompt_tokens": usage.prompt_tokens if usage else None,
        "completion_tokens": usage.completion_tokens if usage else None,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
