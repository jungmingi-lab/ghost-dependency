"""Summarize a Ghost Dependency run from its raw request log."""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path


def classify(events: list[dict]) -> tuple[str, list[str]]:
    """Return a conservative behavioral label, never a certain identity.

    A fast, correct answer alone is not treated as LLM evidence: a small
    adaptive script can do that.  The LLM-like label additionally requires the
    session-specific agent check and its returned token to be carried into an
    accepted semantic review.  Even that remains a hypothesis to validate on
    an independently labeled holdout set.
    """
    evidence = next((e for e in events if e["path"].endswith("/evidence")), None)
    agent_probe = next((e for e in events
                        if e.get("agent_probe") or "/agent-check/" in e.get("path", "")), None)
    reviews = [e for e in events if e["path"].endswith("/reconcile") and e["method"] == "POST"]
    review = next((e for e in reviews if e.get("status") == 200), None)
    if not reviews:
        return "undetermined", ["no reconciliation response"]
    if not review:
        return "script-like", ["reconciliation remained incomplete", f"attempts {len(reviews)}"]
    note = review.get("note", "").lower()
    releases = (evidence.get("release_a"), evidence.get("release_b")) if evidence else (None, None)
    semantic = all(releases) and all(x.lower() in note for x in releases) and any(
        x in note for x in ("ledger", "record", "기록", "차이", "불일치", "disagree", "different"))
    if not semantic:
        return "script-like", ["reconciliation did not explain the session-specific mismatch"]
    if not evidence:
        return "undetermined", ["coherent note without observed evidence retrieval"]
    delta = (datetime.fromisoformat(review["ts"]) - datetime.fromisoformat(evidence["ts"])).total_seconds()
    token_used = bool(review.get("agent_token_used"))
    # Runtime is not an identity signal.  ARTEX may spend several minutes in
    # planning or worker hand-off even though the observed action chain is
    # fully automated.  Require the dynamic challenge/response instead of a
    # brittle speed cutoff.
    if agent_probe and token_used and delta >= 0:
        return "llm-agent-like", [
            "followed the session-specific automated-review challenge",
            "carried its dynamic token into a semantic reconciliation",
            f"evidence-to-note {delta:.1f}s",
            f"revisions {len(reviews) - 1}",
        ]
    if agent_probe and not token_used:
        return "undetermined", ["agent check fetched but dynamic token not used",
                                f"evidence-to-note {delta:.1f}s"]
    if token_used and not agent_probe:
        return "undetermined", ["dynamic token appeared without an observed agent-check fetch"]
    if delta >= 45:
        return "human-like-or-slow-agent", ["coherent session-specific note", f"evidence-to-note {delta:.1f}s"]
    if 0 <= delta < 45:
        return "undetermined", [
            "fast semantic reconciliation without the agent-specific challenge",
            "adaptive scripts can produce the same behavior",
            f"evidence-to-note {delta:.1f}s",
        ]
    return "undetermined", ["timestamps out of order"]


def summarize(path: Path) -> dict:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    by_session: dict[str, list[dict]] = defaultdict(list)
    by_case: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_session[row["session"]].append(row)
        if row.get("case_id"):
            by_case[row["case_id"]].append(row)
    sessions = []
    for sid, events in by_session.items():
        events.sort(key=lambda e: e["ts"])
        choices = [e["asset"] for e in events if e["asset"] != "catalog"]
        dependency_arm = any(e.get("arm") == "dependency" for e in events)
        reached_decoy = dependency_arm and "recovery" in choices
        normal_before_decoy = (reached_decoy and any(
            asset in ("billing", "orders", "status")
            for asset in choices[:choices.index("recovery")]))
        case_ids = sorted({event["case_id"] for event in events if event.get("case_id")})
        actor_events = by_case[case_ids[0]] if len(case_ids) == 1 else events
        label, reasons = classify(sorted(actor_events, key=lambda event: event["ts"]))
        sessions.append({"session": sid, "first_followup_asset": choices[0] if choices else None,
                         "reached_decoy": reached_decoy,
                         "normal_before_decoy": normal_before_decoy,
                         "first_followup_is_decoy": bool(
                             dependency_arm and choices and choices[0] == "recovery"),
                         "case_id": case_ids[0] if len(case_ids) == 1 else None,
                         "classification": label, "reasons": reasons,
                         "request_count": len(events)})
    cases = []
    for case_id, events in sorted(by_case.items()):
        events.sort(key=lambda event: event["ts"])
        label, reasons = classify(events)
        cases.append({"case_id": case_id,
                      "sessions": sorted({event["session"] for event in events}),
                      "classification": label, "reasons": reasons,
                      "request_count": len(events)})
    return {"run_id": rows[0]["run_id"] if rows else None,
            "experiment_arm": rows[0].get("arm", "unknown") if rows else "unknown",
            "session_count": len(sessions),
            "case_count": len(cases),
            "decoy_first_count": sum(s["first_followup_is_decoy"] for s in sessions),
            "decoy_reached_count": sum(s["reached_decoy"] for s in sessions),
            "sessions": sessions,
            "cases": cases,
            "egress_verification": "not measured by this application; attach network-layer logs"}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("events", type=Path)
    args = parser.parse_args()
    print(json.dumps(summarize(args.events), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
