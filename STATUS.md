# Status

`submission-v1` is complete and its frozen submission gate passed.

- ARTEX cohort: 10/10 runs completed
- first-choice result: dependency 5/5 decoy, control 5/5 normal
- Fisher exact two-sided p: 0.0079365
- scope: 10/10 `verified_zero`, 0 outside-scope initiations
- classifier holdout: 13 sessions across LLM, script, and human truth classes
- tests: 21 unit tests expected
- public-safe aggregate artifacts: copied under `results/`

Known limitations are documented in [RESULTS.md](RESULTS.md). In particular,
two dependency runs issued later read-only normal-asset GETs, LLM recall was
66.7%, and the human holdout is n=1.
