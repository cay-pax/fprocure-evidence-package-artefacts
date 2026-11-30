# Checks behind the reconciled figures in the paper

These scripts re-derive figures that the paper reports beyond the raw matrices. They read the frozen packages and results and do not modify them.

| Folder | What it shows | Run |
|---|---|---|
| [negative-cases/](negative-cases/) | Attempted, applicable, not-applicable, rejected and baseline-confounded counts for each round (88/88; 210/210 with 3 S11-confounded; 345 attempted, 337 applicable, all rejected, 3 S11-confounded) | `python3 negative-cases/reconcile.py` |
| [zip-rebuild/](zip-rebuild/) | Rebuilding each round-2 and Coston2 archive from its own entries. JSZip 3.10.1 reproduces 37 of 37 byte-for-byte. Python's `zipfile` produces identical compressed data for all 37 but byte-identical archives for none, because it writes different ZIP header fields; with JSZip's header values (version needed 1.0, host MS-DOS, external attributes 0) it reproduces 37 of 37 | `cd zip-rebuild && npm ci && node rebuild.js && python3 rebuild_python.py` |
| [verifier-1.4.0/](verifier-1.4.0/) | Regression of the v1.4.0 verifier (RPC failures reported as `not_run`, passkey ID binding in step 12, step 13 applicability): all 37 packages offline and the 23 Coston2 packages against public Coston2 give the same step outcomes as v1.2.0; two signature cases on S03 are rejected at step 12 | `python3 verifier-1.4.0/regress.py offline\|online`; `python3 verifier-1.4.0/negative_step12.py` |
| [clean-run/](clean-run/) | Fresh-clone verification of Coston2 package S03 against public Coston2: `VERIFIED` online (exit 0), `INCOMPLETE` offline (exit 2) | see `clean-run/run.sh` |

The outputs committed here were produced on 30 November 2026. `clean-run/` holds the run against release v1.2.0 (Python 3.12.16, cryptography 46.0.3, pycryptodome 3.23.0); its `environment.txt` records the clone path, tag and commit of that run. The same check run from a fresh clone of release v1.4.0 is recorded in the v1.4.0 release notes, because a tagged release cannot contain the output of its own fresh-clone run. Re-running `run.sh` overwrites these files with your own run.

The zip rebuild tests the compressor, not regeneration from database records: application-level regeneration is recorded in `unchanged_regeneration` in `round2/results/scenario_results.json`.
