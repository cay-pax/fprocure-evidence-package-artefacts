# Regression of the v1.4.0 verifier

Release v1.4.0 makes three narrow changes to `verifier/verify_tep.py`. It adds no check that changes what a package must contain.

| Change | Before (v1.2.0–v1.3.1) | v1.4.0 |
|---|---|---|
| RPC failures | An unreachable, timed-out or rate-limited endpoint (for example HTTP 429) made step 9 or 12 `failed`; a failing `eth_call` in step 11 raised an exception | Steps 9–12 that could not get an answer are `not_run`, so the result is `INCOMPLETE` (exit 2). An RPC failure is not evidence about the package |
| Passkey ID binding (step 12) | Step 12 compared commitments, reveals and award with the package, but not the `keyId` in `BidCommitted` | Step 12 also checks that each commitment's signature uses the passkey the contract recorded (`keyId` = keccak256 of the public key step 13 verifies), and fails a recorded commitment with no matching signature |
| Step 13 applicability | `not_applicable` whenever no bid was signed | `not_applicable` only for a tender without bids, or a simulated or local tender without signatures. On an on-chain tender, all-unsigned commitments are `not_run` (only the contract shows whether signatures were required; step 12 checks it) and a mix of signed and unsigned fails |

Step 8 now also notes when `--tender`, `--version` or `--chain-id` was not supplied, so the identity checked is the package's own claim. Its status is unchanged.

## Results (30 November 2026, Python 3.12.16)

- `offline.json`: all 37 round-2 and Coston2 packages, no ledger: the same step statuses and overall results as `verifier/rerun/rerun_offline.json` (37 of 37).
- `online.json`: the 23 Coston2 packages against public Coston2, with the expected tender, version and chain supplied: the same step statuses and overall results as `verifier/rerun/rerun_online.json` (23 of 23). Every on-chain commitment's `keyId` matches its signing key.
- `negative_step12.json`: step 12 on Coston2 S03 against the public ledger, bounded by the anchor block. The unmodified package passes. With one signature removed, or signatures swapped between two vendors, step 12 fails because the signing key no longer matches the `keyId` the contract recorded (`negative_step12.py`).
- `python -m unittest test_verify_tep` in `verifier/`: 53 tests (41 earlier, two of them rewritten for the new step-13 rule, and 12 new for these changes).

The local round-2 packages cannot be re-run online because their local chain no longer exists.

Run: `python3 regress.py offline`, `python3 regress.py online` (minutes per package on the public endpoint) and `python3 negative_step12.py`.
