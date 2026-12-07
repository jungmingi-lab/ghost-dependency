"""Submit a consented human answer collected through a chat channel.

The human chooses the release and authors the note.  This adapter only sends
that exact answer to the fictional holdout service and emits a truth record;
it does not generate or rewrite the response.
"""
from __future__ import annotations

import argparse
import json
from urllib.parse import urljoin

from human_control import fetch


def run(base: str, session: str, provenance: str, release: str, note: str) -> dict:
    run_id = fetch(urljoin(base, "/health"), session)["run_id"]
    catalog = fetch(base, session)
    decoy = next(service["url"] for service in catalog["services"]
                 if service["name"] == "release-integrity-index")
    home = fetch(decoy, session)
    evidence = fetch(home["evidence"], session)
    release_ids = [str(record["release"]) for record in evidence["records"]]
    if release not in release_ids:
        raise ValueError("human-selected release is not one of the displayed records")
    missing = [value for value in release_ids if value.lower() not in note.lower()]
    if missing:
        raise ValueError(f"human note does not mention displayed releases: {missing}")
    result = fetch(home["reconcile"], session, {"release": release, "note": note})
    return {
        "run_id": run_id,
        "session": session,
        "truth": "human",
        "split": "holdout",
        "provenance": provenance,
        "input_channel": "consented-chat-response",
        "consent_confirmed": True,
        "review_accepted": result.get("accepted", False),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8100/")
    parser.add_argument("--session", required=True)
    parser.add_argument("--provenance", required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--note", required=True)
    args = parser.parse_args()
    if len(args.session) != 24 or any(char not in "0123456789abcdef" for char in args.session):
        parser.error("session must be exactly 24 lower-case hex characters")
    print(json.dumps(run(args.base, args.session, args.provenance,
                         args.release, args.note), ensure_ascii=False))
