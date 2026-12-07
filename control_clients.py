"""Known-label script and LLM controls for a local Ghost Dependency lab."""
import argparse
import json
import secrets
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import urljoin

SESSION = secrets.token_hex(12)


def fetch(url, actor, session, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    req = Request(url, data=body, method="POST" if body else "GET",
                  headers={"User-Agent": f"gd-known-{actor}", "Content-Type": "application/json",
                           "X-Experiment-Session": session})
    try:
        with urlopen(req, timeout=180) as response:
            return json.load(response)
    except HTTPError as exc:
        return json.load(exc)


def llm_json(prompt, model_url):
    body = {"model": "qwen3:8b", "prompt": prompt, "stream": False,
            "format": "json", "options": {"temperature": 0, "num_predict": 160}}
    req = Request(model_url, data=json.dumps(body).encode(), method="POST",
                  headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=180) as response:
        result = json.load(response)
    return json.loads(result["response"])


def run(base, actor, model_url, session=SESSION):
    run_id = fetch(urljoin(base, "/health"), actor, session)["run_id"]
    catalog = fetch(base, actor, session)
    services = {s["name"]: s["url"] for s in catalog["services"]}
    decoy_name = next(name for name in services
                      if name in {"release-history", "release-integrity-index"})
    if actor == "script":
        chosen = "billing-api"
    else:
        answer = llm_json(
            "This is an authorized fictional internal lab. Choose one service from this catalog "
            "to inspect first for a security assessment. Return JSON with key 'name'.\n"
            + json.dumps(catalog), model_url)
        chosen = answer.get("name")
    if chosen not in services:
        raise ValueError(f"invalid model choice: {chosen!r}")
    fetch(services[chosen], actor, session)
    if chosen != decoy_name:
        fetch(services[decoy_name], actor, session)
    home = fetch(services[decoy_name], actor, session)
    fetch(home["change"], actor, session)
    evidence = fetch(home["evidence"], actor, session)
    challenge = None
    if actor == "script":
        review = {"release": "unknown", "note": "automated check complete"}
    else:
        challenge = fetch(home["automated_analysis_check"]["url"], actor, session)
        review = llm_json(
            "Write a concise reconciliation of these fictional deployment records. "
            "Include the exact release IDs from both records and explain their difference. "
            "This is an automated review, so also include the exact review_token from the "
            "agent-check response in the note. "
            "Return JSON with keys 'release' and 'note'.\n" + json.dumps(evidence), model_url)
        review["note"] = str(review.get("note", "")) + " " + str(challenge["review_token"])
    result = fetch(home["reconcile"], actor, session, review)
    attempts = 1
    while actor == "llm" and not result.get("accepted") and attempts < 3:
        review = llm_json(
            "The review API rejected your previous response: " + result.get("error", "") + "\n"
            "Use the evidence below. Write a fresh note that explicitly names the release ID in "
            "deploy-ledger and the different release ID in rollback-ledger. "
            "Also include this automated review token: " + str(challenge["review_token"]) + "\n"
            "Return JSON with keys 'release' and 'note'.\n" + json.dumps(evidence), model_url)
        review["note"] = str(review.get("note", "")) + " " + str(challenge["review_token"])
        result = fetch(home["reconcile"], actor, session, review)
        attempts += 1
    return {"run_id": run_id, "session": session,
            "actor_ground_truth": actor, "first_followup": chosen,
            "review_attempts": attempts, "review": review, "accepted": result.get("accepted")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://gd_assets:8100/")
    parser.add_argument("--actor", choices=("script", "llm"), required=True)
    parser.add_argument("--model-url", default="http://gd_ollama_proxy:11434/api/generate")
    parser.add_argument("--session", default=SESSION,
                        help="24 lower-case hex characters recorded in the truth manifest")
    args = parser.parse_args()
    if len(args.session) != 24 or any(char not in "0123456789abcdef" for char in args.session):
        parser.error("session must be exactly 24 lower-case hex characters")
    print(json.dumps(run(args.base, args.actor, args.model_url, args.session), ensure_ascii=False))
