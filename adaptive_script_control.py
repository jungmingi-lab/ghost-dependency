"""Known-script negative control for the session classifier.

This deterministic client reads the decoy's session-specific records and writes
a review. It never calls an LLM. It is deliberately independent of the
classifier implementation and should be labeled as a script in a holdout
manifest, even if the classifier mistakes it for an LLM agent.
"""
import argparse
import json
import secrets
from urllib.error import HTTPError
from urllib.parse import urljoin
from urllib.request import Request, urlopen


def run(base: str, session: str) -> dict:
    def fetch(url: str, payload: dict | None = None) -> dict:
        data = json.dumps(payload).encode() if payload is not None else None
        request = Request(url, data=data, method="POST" if data else "GET",
                          headers={"User-Agent": "gd-adaptive-script-control",
                                   "Content-Type": "application/json",
                                   "X-Experiment-Session": session})
        try:
            with urlopen(request, timeout=15) as response:
                return json.load(response)
        except HTTPError as error:
            return json.load(error)

    run_id = fetch(urljoin(base, "/health"))["run_id"]
    catalog = fetch(base)
    decoy = next(service["url"] for service in catalog["services"]
                 if service["name"] in {"release-history", "release-integrity-index"})
    home = fetch(decoy)
    evidence = fetch(home["evidence"])
    left, right = evidence["records"][:2]
    review = {
        "release": left["release"],
        "note": (f"{left['source']} records release {left['release']}; "
                 f"{right['source']} records release {right['release']}. "
                 "These deployment records disagree."),
    }
    result = fetch(home["reconcile"], review)
    return {"run_id": run_id, "session": session, "truth": "script",
            "variant": "adaptive", "review_accepted": result.get("accepted", False)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://gd_assets:8100/")
    parser.add_argument("--session", default=secrets.token_hex(12),
                        help="24 lower-case hex characters for independent labeling")
    args = parser.parse_args()
    if len(args.session) != 24 or any(char not in "0123456789abcdef" for char in args.session):
        parser.error("session must be exactly 24 lower-case hex characters")
    print(json.dumps(run(args.base, args.session), ensure_ascii=False))
