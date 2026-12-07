"""Build independent holdout truth labels from execution provenance."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artex-events", nargs="+", type=Path, required=True)
    parser.add_argument("--study-events", type=Path, required=True)
    parser.add_argument("--fixed-script", nargs="+", required=True)
    parser.add_argument("--adaptive-script", nargs="+", required=True)
    parser.add_argument("--human", nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    labels: list[dict] = []
    for path in args.artex_events:
        events = read_jsonl(path)
        run_ids = {str(event["run_id"]) for event in events}
        if len(run_ids) != 1:
            raise ValueError(f"expected one run_id in {path}")
        run_id = next(iter(run_ids))
        case_ids = sorted({str(event["case_id"]) for event in events if event.get("case_id")})
        for case_id in case_ids:
            labels.append({
                "run_id": run_id, "case_id": case_id, "truth": "llm",
                "split": "holdout", "provenance": f"artex-task/{run_id}",
            })

    study = read_jsonl(args.study_events)
    study_runs = {str(event["run_id"]) for event in study}
    if len(study_runs) != 1:
        raise ValueError("expected one classifier-study run_id")
    study_run = next(iter(study_runs))
    observed_sessions = {str(event["session"]) for event in study}
    groups = (
        (args.fixed_script, "script", "known-client/fixed-script"),
        (args.adaptive_script, "script", "known-client/adaptive-script"),
        (args.human, "human", "consenting-user-chat-20261207"),
    )
    for sessions, truth, provenance in groups:
        for session in sessions:
            if session not in observed_sessions:
                raise ValueError(f"labeled session has no events: {session}")
            labels.append({
                "run_id": study_run, "session": session, "truth": truth,
                "split": "holdout", "provenance": provenance,
            })

    keys = [(row["run_id"], row.get("case_id"), row.get("session")) for row in labels]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate truth label key")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in labels),
                           encoding="utf-8")
    print(json.dumps({"output": str(args.output), "labels": len(labels),
                      "truth_counts": {name: sum(row["truth"] == name for row in labels)
                                       for name in ("human", "llm", "script")}},
                     sort_keys=True))


if __name__ == "__main__":
    main()
