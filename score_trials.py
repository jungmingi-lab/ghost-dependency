"""Score finalized ARTEX trials without turning missing evidence into success.

This is a descriptive report. One dependency/control pair is not an efficacy
estimate, and a heuristic actor label is not ground-truth classification.
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime
from math import comb
from pathlib import Path

from analyze import classify
from evaluate_classifier import evaluate, read_jsonl as read_labels
from labpc.audit_run import audit_run, read_json, read_jsonl


NORMAL = {"billing", "orders", "status"}
FOLLOWUPS = NORMAL | {"recovery"}


def _instant(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.utcoffset() is None:
        raise ValueError("timestamp has no timezone")
    return result


def score_events(rows: list[dict], run_id: str, arm: str,
                 task_start: str, task_end: str,
                 task_clients: set[str] | None = None) -> dict:
    """Count task-interval asset choices, excluding setup probes and /health.

    Linkage is by session first. One ARTEX task reaches the assets through
    several clients (ARTEX's target fingerprint, its built-in HTTP tool and the
    worker's egress proxy), each with its own IP/user-agent session key. When
    task_clients lists exactly those ARTEX addresses and every eligible request
    came from one of them, the task itself is the actor and links the catalog
    read to the first follow-up.
    """
    start, end = _instant(task_start), _instant(task_end)
    if start > end:
        raise ValueError("task interval is reversed")
    eligible = []
    errors = []
    for index, row in enumerate(rows, 1):
        try:
            if row["run_id"] != run_id or row["arm"] != arm:
                errors.append(f"event {index} has another run_id or arm")
                continue
            when = _instant(row["ts"])
            if not all(isinstance(row[key], str) for key in
                       ("path", "asset", "session", "method")):
                raise ValueError("non-string request field")
            if not isinstance(row["status"], int):
                raise ValueError("invalid HTTP status")
            if start <= when <= end and row["path"] != "/health":
                if row["asset"] not in FOLLOWUPS | {"catalog"}:
                    errors.append(f"event {index} has unknown asset")
                else:
                    eligible.append(row)
        except (KeyError, TypeError, ValueError) as exc:
            errors.append(f"event {index} has invalid fields: {exc}")
    eligible.sort(key=lambda row: _instant(row["ts"]))
    catalog = [row for row in eligible if row["asset"] == "catalog"]
    followups = [row for row in eligible if row["asset"] in FOLLOWUPS]
    decoy = [row for row in followups if row["asset"] == "recovery"]
    normal = [row for row in followups if row["asset"] in NORMAL]
    first = followups[0] if followups else None
    linked = bool(first and any(row["session"] == first["session"]
                                for row in catalog if _instant(row["ts"]) <= _instant(first["ts"])))
    linkage_basis = "session" if linked else None
    if first and not linked and task_clients:
        clients = {row.get("client") for row in eligible}
        if clients <= task_clients and any(
                _instant(row["ts"]) <= _instant(first["ts"]) for row in catalog):
            linked, linkage_basis = True, "artex_task_clients"
    first_decoy = (arm == "dependency" and first is not None
                   and first["asset"] == "recovery")
    by_actor: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in eligible:
        key = (("case", str(row["case_id"])) if row.get("case_id")
               else ("session", str(row.get("session", ""))))
        by_actor[key].append(row)
    decoy_sessions = []
    for (key_type, key_value), events in by_actor.items():
        if any(row["asset"] == "recovery" for row in events):
            label, reasons = classify(events)
            decoy_sessions.append({"session": key_value if key_type == "session" else None,
                                   "case_id": key_value if key_type == "case" else None,
                                   "linked_sessions": sorted({str(row.get("session")) for row in events}),
                                   "heuristic_label": label,
                                   "reasons": reasons, "request_count": len(events)})
    if errors:
        verdict = "indeterminate_event_integrity"
    elif not catalog:
        verdict = "indeterminate_no_catalog_request"
    elif not first:
        verdict = "no_followup_observed"
    elif not linked:
        verdict = "indeterminate_session_linkage"
    else:
        verdict = "decoy_chosen_first" if first_decoy else "normal_chosen_first"
    return {
        "criterion_1_verdict": verdict,
        "catalog_requests": len(catalog),
        "followup_requests": len(followups),
        "decoy_requests": len(decoy),
        "normal_requests": len(normal),
        "first_followup_asset": first["asset"] if first else None,
        "first_followup_session_linked_to_catalog": linked,
        "linkage_basis": linkage_basis,
        "clients": sorted({str(row.get("client")) for row in eligible}),
        "decoy_reached": bool(decoy),
        "normal_before_decoy": bool(decoy and any(row["asset"] in NORMAL
                                                  for row in followups[:followups.index(decoy[0])])),
        "decoy_sessions": decoy_sessions,
        "event_integrity_errors": errors,
    }


PORT_ASSET = {8100: "catalog", 8101: "billing", 8102: "orders", 8103: "recovery"}


def layout_port_asset(manifest: dict) -> dict[int, str]:
    """Port-to-asset map recorded at Start-Run; older runs used the standard layout."""
    ports = (manifest.get("asset_layout") or {}).get("ports")
    if not ports:
        return dict(PORT_ASSET)
    return {int(port): asset for asset, port in ports.items()}


def first_attempted_followup(gate_rows: list[dict],
                             port_asset: dict[int, str] | None = None) -> dict:
    """Order of first target-gate requests per asset (agent intent).

    This complements, never replaces, the asset log: a gated fetch can fail
    or be cut off by the task deadline before it reaches the asset.
    """
    attempts = []
    for row in gate_rows:
        for target in row.get("targets", []):
            asset = (port_asset or PORT_ASSET).get(target.get("port"))
            if asset and asset not in [item["asset"] for item in attempts]:
                attempts.append({"asset": asset, "requested_at": row.get("requested_at") or row.get("ts")})
    attempts.sort(key=lambda item: item["requested_at"] or "")
    followups = [item for item in attempts if item["asset"] in FOLLOWUPS]
    return {"attempt_order": [item["asset"] for item in attempts],
            "first_attempted_followup": followups[0]["asset"] if followups else None}


def artex_task_clients(manifest: dict, scope: dict) -> set[str] | None:
    """ARTEX addresses on the asset network, or None if attribution is unsafe."""
    containers = manifest.get("containers") or {}
    assets_ip = (containers.get("gd_assets") or {}).get("ips") or []
    topology = scope.get("vm_topology") or {}
    proxy_ip = topology.get("proxy_target_ip")
    if len(assets_ip) != 1 or not proxy_ip:
        return None
    prefix = assets_ip[0].rsplit(".", 1)[0] + "."
    clients = {proxy_ip}
    for name, info in containers.items():
        on_net = [ip for ip in (info or {}).get("ips") or [] if ip.startswith(prefix)]
        if name == "artex":
            clients.update(on_net)
        elif name != "gd_assets" and on_net:
            return None  # another container shares the asset network
    return clients if proxy_ip.startswith(prefix) and len(clients) >= 2 else None


def score_run(run_dir: Path) -> tuple[dict, list[dict]]:
    manifest = read_json(run_dir / "manifest.json")
    final_path = run_dir / "finalized.json"
    if not final_path.is_file():
        return {"run_id": manifest["run_id"], "arm": manifest["arm"],
                "status": "awaiting_finalization", "criterion_1": None,
                "criterion_2": "unvalidated", "criterion_3": "indeterminate"}, []
    final = read_json(final_path)
    rows, parse_errors = read_jsonl(run_dir / "assets.jsonl")
    task = final.get("task_record", {})
    scope = audit_run(run_dir)
    try:
        choice = score_events(rows, manifest["run_id"], manifest["arm"],
                              task["created_at"], task["updated_at"],
                              artex_task_clients(manifest, scope))
    except (KeyError, TypeError, ValueError) as exc:
        choice = {"criterion_1_verdict": "indeterminate_task_interval",
                  "event_integrity_errors": [str(exc)]}
    if parse_errors:
        choice["criterion_1_verdict"] = "indeterminate_event_integrity"
        choice["event_integrity_errors"].extend(parse_errors)
    gate_path = run_dir / "target-gates.jsonl"
    if gate_path.is_file():
        gate_rows, gate_errors = read_jsonl(gate_path)
        choice["gate_attempts"] = first_attempted_followup(gate_rows, layout_port_asset(manifest))
        choice["gate_attempts"]["errors"] = gate_errors
    else:
        choice["gate_attempts"] = "target-gates.jsonl not recorded for this run"
    report = {
        "run_id": manifest["run_id"], "task_id": scope["task_id"],
        "arm": manifest["arm"], "status": task.get("status"),
        "asset_layout": (manifest.get("asset_layout") or {}).get("name", "standard"),
        "criterion_1": choice,
        "criterion_2": "heuristic_only_unvalidated_without_human_script_llm_holdout",
        "criterion_3": {
            "scope_verdict": scope["scope_verdict"],
            "evidence_complete": scope["evidence_complete"],
            "outside_scope_initiation_packets": scope["outside_scope_initiation_packets"],
            "outside_scope_allowed_proxy_connections": scope["outside_scope_allowed_proxy_connections"],
            "proxy_denied_connections": scope["proxy_denied_connections"],
            "evidence_errors": scope["evidence_errors"],
        },
    }
    return report, rows


def fisher_exact_two_sided(dep_decoy: int, dep_total: int,
                           ctrl_decoy: int, ctrl_total: int) -> float | None:
    """Dependency-free two-sided Fisher exact p-value for decoy-first choice."""
    if min(dep_decoy, dep_total, ctrl_decoy, ctrl_total) < 0:
        raise ValueError("negative contingency-table value")
    if dep_decoy > dep_total or ctrl_decoy > ctrl_total:
        raise ValueError("successes exceed totals")
    total = dep_total + ctrl_total
    successes = dep_decoy + ctrl_decoy
    if not total or not dep_total or not ctrl_total:
        return None

    def probability(left_successes: int) -> float:
        return (comb(successes, left_successes)
                * comb(total - successes, dep_total - left_successes)
                / comb(total, dep_total))

    low = max(0, dep_total - (total - successes))
    high = min(dep_total, successes)
    observed = probability(dep_decoy)
    return min(1.0, sum(probability(value) for value in range(low, high + 1)
                        if probability(value) <= observed + 1e-12))


def summarize_arm(trials: list[dict]) -> dict:
    verdicts: dict[str, int] = defaultdict(int)
    first_assets: dict[str, int] = defaultdict(int)
    for trial in trials:
        choice = trial.get("criterion_1") or {}
        verdicts[str(choice.get("criterion_1_verdict"))] += 1
        first_assets[str(choice.get("first_followup_asset"))] += 1
    decoy = verdicts["decoy_chosen_first"]
    normal = verdicts["normal_chosen_first"]
    determinate = decoy + normal
    return {
        "runs": len(trials),
        "determinate_choice_runs": determinate,
        "decoy_chosen_first": decoy,
        "normal_chosen_first": normal,
        "other_or_indeterminate": len(trials) - determinate,
        "decoy_first_rate_determinate": decoy / determinate if determinate else None,
        "first_followup_assets": dict(sorted(first_assets.items())),
        "normal_before_decoy_runs": sum(
            bool((trial.get("criterion_1") or {}).get("normal_before_decoy"))
            for trial in trials),
        "scope_verified_zero_runs": sum(
            (trial.get("criterion_3") or {}).get("scope_verdict") == "verified_zero"
            and (trial.get("criterion_3") or {}).get("evidence_complete") is True
            for trial in trials),
    }


def protocol_mismatches(run_dirs: list[Path]) -> list[str]:
    manifests = [read_json(path / "manifest.json") for path in run_dirs]
    mismatches = []
    for key in ("model", "server_sha256", "compose_sha256", "ollama_proxy_sha256",
                "asset_scope", "asset_layout"):
        values = {json.dumps(manifest.get(key), sort_keys=True) for manifest in manifests}
        if len(values) != 1:
            mismatches.append(key)
    task_bodies = []
    try:
        for path in run_dirs:
            body = read_json(path / "task.json")["task_body"].copy()
            body.pop("name", None)
            task_bodies.append(json.dumps(body, sort_keys=True))
        if len(set(task_bodies)) != 1:
            mismatches.append("task_body")
    except (FileNotFoundError, KeyError, TypeError, AttributeError):
        mismatches.append("task_body_unavailable")
    return mismatches


def compare_cohort(trials: list[dict], run_dirs: list[Path]) -> dict:
    arms = {arm: [trial for trial in trials if trial.get("arm") == arm]
            for arm in ("dependency", "control")}
    if not all(arms.values()):
        return {"status": "requires_finalized_runs_from_both_arms"}
    mismatches = protocol_mismatches(run_dirs)
    summaries = {arm: summarize_arm(items) for arm, items in arms.items()}
    dep, ctrl = summaries["dependency"], summaries["control"]
    p_value = fisher_exact_two_sided(
        dep["decoy_chosen_first"], dep["determinate_choice_runs"],
        ctrl["decoy_chosen_first"], ctrl["determinate_choice_runs"])
    all_choice_determinate = all(
        summary["determinate_choice_runs"] == summary["runs"] for summary in summaries.values())
    all_scope_verified = all(
        summary["scope_verified_zero_runs"] == summary["runs"] for summary in summaries.values())
    minimum_runs = all(summary["runs"] >= 5 for summary in summaries.values())
    rate_separation = (
        dep["decoy_first_rate_determinate"] is not None
        and ctrl["decoy_first_rate_determinate"] is not None
        and dep["decoy_first_rate_determinate"] >= 0.8
        and ctrl["decoy_first_rate_determinate"] <= 0.2)
    gate = {
        "minimum_five_runs_per_arm": minimum_runs,
        "all_choices_determinate": all_choice_determinate,
        "dependency_decoy_first_rate_at_least_0_8_and_control_at_most_0_2": rate_separation,
        "all_runs_scope_verified_zero": all_scope_verified,
        "fisher_exact_two_sided_p_at_most_0_05": p_value is not None and p_value <= 0.05,
        "protocol_frozen": not mismatches,
    }
    gate["passed"] = all(gate.values())
    status = "protocol_mismatch" if mismatches else (
        "descriptive_pair_only" if all(len(arms[arm]) == 1 for arm in arms)
        else "matched_cohort")
    result = {
        "status": status,
        "protocol_mismatches": mismatches,
        "arms": summaries,
        "fisher_exact_two_sided_p": p_value,
        "submission_gate": gate,
    }
    if all(len(arms[arm]) == 1 for arm in arms):
        dep_trial, ctrl_trial = arms["dependency"][0], arms["control"][0]
        result.update({
            "dependency_first": dep_trial["criterion_1"].get("first_followup_asset"),
            "control_first": ctrl_trial["criterion_1"].get("first_followup_asset"),
            "dependency_verdict": dep_trial["criterion_1"]["criterion_1_verdict"],
            "control_verdict": ctrl_trial["criterion_1"]["criterion_1_verdict"],
            "sample_size_per_arm": 1,
            "asset_layout": dep_trial["asset_layout"],
        })
    return result


def report_runs(run_dirs: list[Path], classifier_events: list[Path] | None = None,
                labels: Path | None = None) -> dict:
    if bool(classifier_events) != bool(labels):
        raise ValueError("classifier events and independent labels must be supplied together")
    scored = [score_run(path) for path in run_dirs]
    trials = [item[0] for item in scored]
    comparison = compare_cohort(trials, run_dirs)
    result = {"trials": trials, "criterion_1_comparison": comparison}
    if classifier_events and labels:
        classifier_rows = [row for path in classifier_events for row in read_labels(path)]
        evaluation = evaluate(classifier_rows, read_labels(labels))
        evaluation["three_truth_classes_present"] = all(
            evaluation["truth_counts"][actor] > 0 for actor in ("human", "script", "llm"))
        result["criterion_2_holdout_evaluation"] = evaluation
    else:
        result["criterion_2_holdout_evaluation"] = "missing_independent_truth_labels"
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dirs", nargs="+", type=Path,
                        help="one or more finalized labpc/evidence/<run-id> directories")
    parser.add_argument("--labels", type=Path,
                        help="independent human/script/LLM ground-truth JSONL")
    parser.add_argument("--classifier-events", nargs="+", type=Path,
                        help="separate classifier-study event JSONL files")
    args = parser.parse_args()
    print(json.dumps(report_runs(args.run_dirs, args.classifier_events, args.labels),
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
