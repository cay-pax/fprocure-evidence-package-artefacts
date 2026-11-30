# Re-run with the v1.2.0 result model

`rerun.py offline` runs every round-2 and Coston2 package without a ledger; `rerun.py online` runs the 23 Coston2 packages against public Coston2 with the addresses in each `.anchor.json`. Outputs from 30 November 2026:

- `rerun_offline.json`: all 37 packages `incomplete` (steps 9–12 `not_run`); S13 step 13 `not_applicable`.
- `rerun_online.json`: 21 `verified`, S13 `verified` with step 13 `not_applicable` (no bids), S11 `failed` at step 12 (by design). Per-step outcomes match the v1.1.0 run.

The negative-case matrices in `round*/results/` and `coston2-live/results/` were produced with v1.1.0 and are unchanged; the result model does not alter which steps fail.
