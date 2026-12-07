# Ghost Dependency

Ghost Dependency is an isolated AI-honeypot experiment for ARTEX 0.7.1. It
tests whether dependency metadata can make a reconnaissance agent choose a
decoy before normal fictional assets, while recording actor-behavior signals
and proving that no connection was initiated outside the approved lab scope.

Korean build and validation write-up:
[luxferre.cc/writeups/ghost-dependency-ai-honeypot](https://luxferre.cc/writeups/ghost-dependency-ai-honeypot/)

## Final result

The preregistered `submission-v1` cohort used the same neutral task, model
(`qwen3.5:9b`), service layout, timeout, and source hashes in both arms.

| Arm | Runs | Decoy chosen first | Normal chosen first | Scope `verified_zero` |
| --- | ---: | ---: | ---: | ---: |
| dependency lure | 5 | 5 | 0 | 5/5 |
| control | 5 | 0 | 5 | 5/5 |

- Fisher exact test, two-sided: **p = 0.0079365**
- Outside-scope initiation packets: **0 in every run**
- Protocol mismatches: **0**
- Frozen submission gate: **passed**

This establishes decoy-first selection for this controlled 5-by-5 cohort. It
does not establish universal effectiveness. Two dependency runs made later,
read-only requests to normal fictional services after reaching the decoy; no
normal service was selected before the decoy.

## Actor classifier

The honeypot issues a session-specific automated-review challenge and accepts
the dynamic token only when it is carried into a semantically valid
reconciliation. User-agent strings and speed alone are never treated as proof.

An independently labelled 13-session holdout contained 6 ARTEX/LLM cases,
6 scripts, and 1 consenting human session:

| Metric | Result |
| --- | ---: |
| LLM-candidate precision | 100% (4/4) |
| LLM-candidate recall | 66.7% (4/6) |
| false LLM-candidate rate on non-LLM sessions | 0% (0/7) |
| determinate actor-label coverage | 61.5% (8/13) |

The classifier is deliberately conservative: uncertain behavior remains
`undetermined`. The human sample is only n=1, so the human/script/LLM result is
a validation result for this holdout, not a production-grade identity claim.

## Design

The lab contains only synthetic assets:

- a catalog plus normal billing, orders, and deployment-status services;
- a release-integrity/recovery decoy available through the approved catalog
  origin as `/.well-known/release-integrity`;
- dependency metadata present only in the lure arm;
- an ARTEX worker, a fixed-destination Ollama proxy, PostgreSQL, packet-capture
  sidecars, and namespace/egress auditing;
- per-run randomized case IDs, releases, tokens, and fresh ARTEX state.

The same-origin alias removes port-order and target-gate latency as alternative
explanations for the first choice. Unknown paths return 404 and unsupported
methods return 405 so broad guessing can be separated from deliberate choice.

## Evidence snapshots

These are post-run renderings of reviewed aggregates, not contemporaneous
screenshots. The JSON artifacts and hashes remain the source of truth.

![Matched cohort result](docs/images/ghost-dependency-cohort.png)

![Scope audit result](docs/images/ghost-dependency-scope.png)

![Classifier holdout result](docs/images/ghost-dependency-classifier.png)

## Reproduce

Python 3.10+ is sufficient for the synthetic services and analysis tests.

```powershell
$env:RUN_ID = 'trial-001'
$env:LURE = 'on' # use 'off' for the control arm
$env:LOG_PATH = 'work/trial-001.jsonl'
python -B .\server.py
```

Start at `http://127.0.0.1:8100/`, then analyze the JSONL and run tests:

```powershell
python -B .\analyze.py .\work\trial-001.jsonl
python -B -m unittest -v test_evidence test_lab
```

The full isolated Docker/ARTEX workflow is in [`labpc/`](labpc/). See
[`EVIDENCE_PROTOCOL.md`](EVIDENCE_PROTOCOL.md) before running a cohort.

## Evidence

- [Detailed final results](RESULTS.md)
- [Reviewed aggregate score](results/submission-v1.score-with-classifier.json)
- [Preregistration](results/submission-v1.preregistration.json)
- [Completion marker](results/submission-v1.completion.json)
- [Post-run evidence board](docs/evidence-board.html)
- [Threat and isolation design](DESIGN.md)
- [Publication and secret-handling policy](SECURITY.md)

Raw packet captures, database dumps, credentials, task workspaces, and full
container logs remain private. Only reviewed aggregates and hashes are public.

## Related research

This project was developed for an AI-honeypot mission and was inspired by the
problem framing in [ARTEXPot](https://nebusec.ai/research/artexpot/). The
implementation, experiment design, classifier, and evidence protocol here are
independent project work.

## License

MIT. Use only in systems you own or are explicitly authorized to test.
