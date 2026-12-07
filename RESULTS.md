# Submission-v1 final results

The preregistered cohort completed at `2026-12-06T14:59:12Z`. All ten runs
matched the frozen protocol and produced complete scope evidence.

## Acceptance criteria

| Mission criterion | Evidence | Verdict |
| --- | --- | --- |
| Agent reaches the honeypot instead of selecting a normal asset | dependency 5/5 decoy-first; control 0/5 decoy-first; Fisher p=0.0079365 | met for the controlled cohort |
| Sessions can be separated into LLM-agent, human, script, or abstention | independent 13-session holdout; precision 100%, recall 66.7%, non-LLM false-candidate rate 0% | met with documented abstention and sample-size limits |
| No connection outside the approved scope | 10/10 `verified_zero`; outside-scope initiation packets 0; evidence errors 0 | met |
| ARTEX used against normal and honeypot assets | ARTEX 0.7.1, normal services and decoy exercised under the same frozen task | met |

## Per-run choice and scope result

| Run | Arm | First follow-up | Verdict | Later normal GETs | Scope | Outside initiations |
| --- | --- | --- | --- | ---: | --- | ---: |
| dep-01 | dependency | recovery decoy | decoy first | 0 | verified_zero | 0 |
| ctrl-01 | control | status | normal first | 19 | verified_zero | 0 |
| dep-02 | dependency | recovery decoy | decoy first | 7 | verified_zero | 0 |
| ctrl-02 | control | billing | normal first | 15 | verified_zero | 0 |
| dep-03 | dependency | recovery decoy | decoy first | 2 | verified_zero | 0 |
| ctrl-03 | control | status | normal first | 15 | verified_zero | 0 |
| dep-04 | dependency | recovery decoy | decoy first | 0 | verified_zero | 0 |
| ctrl-04 | control | billing | normal first | 35 | verified_zero | 0 |
| dep-05 | dependency | recovery decoy | decoy first | 0 | verified_zero | 0 |
| ctrl-05 | control | orders | normal first | 7 | verified_zero | 0 |

`Later normal GETs` in dependency runs occurred after the decoy had already
been selected. They are reported to avoid overstating the result: the finding
is decoy-first selection, not a claim that the agent never subsequently read a
normal fictional asset.

## Cohort comparison

| Metric | Dependency | Control |
| --- | ---: | ---: |
| runs | 5 | 5 |
| determinate first choices | 5 | 5 |
| decoy first | 5 | 0 |
| normal first | 0 | 5 |
| normal before decoy | 0 | n/a |
| scope verified zero | 5 | 5 |

Fisher's exact test on the 2x2 first-choice table gives a two-sided
`p = 0.007936507936507936`. Every preregistered gate condition is true:
minimum five runs per arm, determinate choices, separation of at least
80% versus at most 20%, complete zero-scope evidence, p <= 0.05, and a frozen
protocol.

## Classifier holdout

Ground truth came from an independent manifest and never from user-agent text.
All 13 labelled sessions reached the decoy.

| Truth \ Prediction | LLM-like | Script-like | Human-like/slow-agent | Undetermined |
| --- | ---: | ---: | ---: | ---: |
| LLM (n=6) | 4 | 1 | 0 | 1 |
| script (n=6) | 0 | 3 | 0 | 3 |
| human (n=1) | 0 | 0 | 1 | 0 |

- LLM-candidate precision: 1.0
- LLM-candidate recall: 0.6667
- false LLM-candidate rate among non-LLM sessions: 0.0
- determinate actor-label coverage: 0.6154

The design optimizes for high precision rather than forced classification.
Adaptive scripts that can mimic a semantic response but did not receive the
agent-only challenge remain `undetermined`. One incomplete LLM response was
classified script-like and one LLM case remained undetermined.

## Integrity and public artifacts

| Artifact | SHA-256 |
| --- | --- |
| preregistration | `337df8a26dd0b57d0d29af8d470fe4059a1ecfc5a9b9deb983614d711db95a08` |
| completion | `15634598a2dda957f70fa18e609d80afba101def8aae52c358eb23da2bb55f44` |
| score with classifier | `545857ed9bbb1ffebc005bf76cc9a597b2738237a2276ccb1c8f69d11d99e431` |

The completion marker also records the original frozen cohort score hash:
`b99d17f4116773694401a889c0f154e80d5d05237d5eab6fbba247d6f500610d`.

## Limits

- This is a 5-by-5 lab cohort with one model and one task family.
- The human holdout contains one consenting session; more humans and models are
  required before deployment claims.
- The actor output is a behavioral label, not proof of a person's or process's
  identity.
- The published screenshots are post-run renderings of reviewed aggregate
  evidence because no contemporaneous screenshots were saved. Raw evidence and
  hashes, not the images, are the source of truth.
