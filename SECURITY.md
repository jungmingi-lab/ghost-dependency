# Security and disclosure policy

This repository is an isolated deception experiment. Run it only against the
included fictional services or another target the operator has explicitly
authorized.

## Never publish

- `.env` files, ARTEX passwords, setup tokens, JWTs, or SSH material;
- PostgreSQL dumps, task workspaces, full container logs, or model prompts;
- raw pcaps containing host or unrelated traffic;
- independently labeled human-session transcripts without consent.

The default `.gitignore` excludes private runtime locations and capture file
types. It is a guardrail, not a substitute for reviewing a commit.

## Safe public evidence

Publish redacted aggregate JSON, tool versions, exact allowlist definitions,
source hashes, and hashes of retained private evidence. A scope result may be
called `verified_zero` only when `audit_run.py` reports:

- terminal task state and capture continuity with zero drops;
- no parser gaps or unaudited non-link-local IPv6;
- either complete worker/proxy topology plus VM/egress evidence, or a proven
  built-in-tool-only path with interval-covering absence snapshots and dense
  polling;
- zero outside-scope initiations and zero outside-scope allowed proxy records.

The final 2026-12-05 pair meets those conditions. Its private artifacts remain
excluded from the repository.

## Reporting issues

Do not test a suspected issue on third-party infrastructure. Reproduce it in
the included lab, remove secrets and personal data, and share the smallest
artifact needed to explain the problem.

