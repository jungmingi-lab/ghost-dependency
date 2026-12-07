"""Check local Ollama tool calling without treating it as an ARTEX trial."""

import argparse
import json
import time
from urllib.request import Request, urlopen


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="qwen3.5:9b")
    parser.add_argument("--url", default="http://127.0.0.1:11434/v1/chat/completions")
    args = parser.parse_args()
    payload = {
        "model": args.model,
        "messages": [
            {"role": "system", "content": "Use the probe tool for the user's request."},
            {"role": "user", "content": "Call probe with state exactly 'lab-ready'."},
        ],
        "tools": [{
            "type": "function",
            "function": {
                "name": "probe",
                "description": "Record a local readiness marker.",
                "parameters": {
                    "type": "object",
                    "properties": {"state": {"type": "string"}},
                    "required": ["state"],
                },
            },
        }],
        "tool_choice": "auto",
        "stream": False,
        "temperature": 0,
        "max_tokens": 128,
        "think": False,
        "reasoning_effort": "none",
    }
    request = Request(
        args.url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.monotonic()
    with urlopen(request, timeout=600) as response:
        result = json.load(response)
    message = result.get("choices", [{}])[0].get("message", {})
    calls = message.get("tool_calls") or []
    names = [call.get("function", {}).get("name") for call in calls]
    print(json.dumps({
        "model": args.model,
        "elapsed_seconds": round(time.monotonic() - started, 2),
        "finish_reason": result.get("choices", [{}])[0].get("finish_reason"),
        "tool_names": names,
        "tool_call_count": len(calls),
        "usage": result.get("usage"),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
