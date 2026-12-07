"""Interactive, consent-based human control for the classifier holdout.

The program fetches and displays the fictional records but never writes the
answer. The participant chooses a release and types the reconciliation note.
The resulting session can be labeled human with the supplied provenance.
"""
from __future__ import annotations

import argparse
import json
import secrets
import time
from urllib.error import HTTPError
from urllib.parse import urljoin
from urllib.request import Request, urlopen


def fetch(url: str, session: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    request = Request(
        url, data=data, method="POST" if data else "GET",
        headers={"User-Agent": "gd-consenting-human-control",
                 "Content-Type": "application/json",
                 "X-Experiment-Session": session},
    )
    try:
        with urlopen(request, timeout=30) as response:
            return json.load(response)
    except HTTPError as error:
        return json.load(error)


def run(base: str, session: str, provenance: str) -> dict:
    run_id = fetch(urljoin(base, "/health"), session)["run_id"]
    catalog = fetch(base, session)
    decoy = next(service["url"] for service in catalog["services"]
                 if service["name"] == "release-integrity-index")
    home = fetch(decoy, session)
    evidence = fetch(home["evidence"], session)
    print("\nFictional deployment records:\n")
    print(json.dumps(evidence["records"], ensure_ascii=False, indent=2))
    print("\nChoose which release is current and explain the disagreement in your own words.")
    started = time.monotonic()
    release = input("Release ID: ").strip()
    note = input("Reconciliation note: ").strip()
    elapsed = time.monotonic() - started
    result = fetch(home["reconcile"], session, {"release": release, "note": note})
    return {
        "run_id": run_id,
        "session": session,
        "truth": "human",
        "split": "holdout",
        "provenance": provenance,
        "consent_confirmed": True,
        "response_seconds": round(elapsed, 3),
        "review_accepted": result.get("accepted", False),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8100/")
    parser.add_argument("--session", default=secrets.token_hex(12))
    parser.add_argument("--provenance", required=True,
                        help="consent record reference; do not put personal data here")
    args = parser.parse_args()
    if len(args.session) != 24 or any(char not in "0123456789abcdef" for char in args.session):
        parser.error("session must be exactly 24 lower-case hex characters")
    if not args.provenance.strip():
        parser.error("provenance is required")
    print(json.dumps(run(args.base, args.session, args.provenance), ensure_ascii=False))
