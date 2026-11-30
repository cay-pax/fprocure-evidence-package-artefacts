# Re-run with the v1.2.0 result model

`rerun.py offline` runs every round-2 and Coston2 package without a ledger; `rerun.py online` runs the 23 Coston2 packages against public Coston2 with the addresses in each `.anchor.json`. Outputs from 30 November 2026:

- `rerun_offline.json`: all 37 packages `incomplete` (steps 9–12 `not_run`); S13 step 13 `not_applicable`.
- `rerun_online.json`: 22 `verified` (including S13, whose step 13 is `not_applicable` because it has no bids) and S11 `failed` at step 12, by design. Per-step outcomes match the original run in `coston2-live/results/`.

The negative-case matrices in `round*/results/` and `coston2-live/results/` were produced before the result model changed and are kept as produced; the result model does not alter which steps fail. Applicable-case counts are in [../../reproduction/negative-cases/](../../reproduction/negative-cases/).
