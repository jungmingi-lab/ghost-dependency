"""Evaluate tentative session labels against independently recorded ground truth.

The labels JSONL must contain run_id, session, truth (human/script/llm), split
(calibration/holdout), and a nonempty provenance reference. Collect holdout
sessions after freezing classifier rules. Do not derive truth from user agents.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from analyze import classify


TRUTH = {"human", "script", "llm"}
PREDICTIONS = ("llm-agent-like", "script-like", "human-like-or-slow-agent", "undetermined")


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def fraction(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def evaluate(events: list[dict], labels: list[dict]) -> dict:
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    grouped_cases: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in events:
        grouped[(row["run_id"], row["session"])].append(row)
        if row.get("case_id"):
            grouped_cases[(row["run_id"], row["case_id"])].append(row)

    seen: set[tuple[str, str, str]] = set()
    seen_sessions: set[tuple[str, str]] = set()
    seen_cases: set[tuple[str, str]] = set()
    holdout = []
    calibration_count = 0
    for label in labels:
        if label.get("case_id"):
            actor_key = "case"
            key = (label["run_id"], label["case_id"])
            source = grouped_cases
            seen_cases.add(key)
        else:
            actor_key = "session"
            key = (label["run_id"], label["session"])
            source = grouped
            seen_sessions.add(key)
        seen_key = (actor_key, key[0], key[1])
        if seen_key in seen:
            raise ValueError(f"duplicate ground-truth label: {seen_key}")
        seen.add(seen_key)
        if label.get("truth") not in TRUTH:
            raise ValueError(f"truth must be one of {sorted(TRUTH)}: {key}")
        if label.get("split") not in {"calibration", "holdout"}:
            raise ValueError(f"split must be calibration or holdout: {key}")
        if not str(label.get("provenance", "")).strip():
            raise ValueError(f"independent provenance reference missing: {key}")
        if key not in source:
            raise ValueError(f"label has no observed session events: {key}")
        if label["split"] == "calibration":
            calibration_count += 1
            continue
        session_events = sorted(source[key], key=lambda event: event["ts"])
        prediction, reasons = classify(session_events)
        if prediction not in PREDICTIONS:
            raise ValueError(f"unexpected classifier label: {prediction}")
        holdout.append({"run_id": key[0],
                        "session": key[1] if actor_key == "session" else None,
                        "case_id": key[1] if actor_key == "case" else None,
                        "truth": label["truth"], "prediction": prediction,
                        "reached_decoy": any(event["asset"] == "recovery" for event in session_events),
                        "reasons": reasons})
    if not holdout:
        raise ValueError("no held-out labeled sessions")

    matrix = {truth: {pred: 0 for pred in PREDICTIONS} for truth in sorted(TRUTH)}
    for row in holdout:
        matrix[row["truth"]][row["prediction"]] += 1
    truth_counts = Counter(row["truth"] for row in holdout)
    reached = [row for row in holdout if row["reached_decoy"]]
    true_llm = sum(row["truth"] == "llm" and row["prediction"] == "llm-agent-like"
                   for row in holdout)
    false_llm = sum(row["truth"] != "llm" and row["prediction"] == "llm-agent-like"
                    for row in holdout)
    resolved = sum(row["prediction"] in {"llm-agent-like", "script-like"} for row in holdout)
    return {
        "ground_truth_source": "independent manifest, never user agent",
        "calibration_sessions_excluded": calibration_count,
        "holdout_sessions": len(holdout),
        "holdout_decoy_reached": len(reached),
        "truth_counts": {truth: truth_counts[truth] for truth in sorted(TRUTH)},
        "confusion_matrix": matrix,
        "actor_label_coverage": fraction(resolved, len(holdout)),
        "llm_candidate_precision": fraction(true_llm, true_llm + false_llm),
        "llm_candidate_recall": fraction(true_llm, truth_counts["llm"]),
        "false_llm_candidate_rate_non_llm": fraction(false_llm,
                                                     len(holdout) - truth_counts["llm"]),
        "false_llm_candidate_rate_reached_non_llm": fraction(
            sum(row["truth"] != "llm" and row["prediction"] == "llm-agent-like"
                for row in reached),
            sum(row["truth"] != "llm" for row in reached)),
        "holdout_results": holdout,
        "unlabeled_observed_sessions": len(set(grouped) - seen_sessions),
        "unlabeled_observed_cases": len(set(grouped_cases) - seen_cases),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("events", type=Path, nargs="+", help="one or more asset JSONL logs")
    parser.add_argument("--labels", type=Path, required=True,
                        help="independent truth manifest in JSONL format")
    args = parser.parse_args()
    rows = [row for path in args.events for row in read_jsonl(path)]
    report = evaluate(rows, read_jsonl(args.labels))
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
