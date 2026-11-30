# Standalone evidence package verifier

`verify_tep.py` checks an F-Procure Tender Evidence Package without F-Procure or its database.
It needs the ZIP and, for the on-chain steps, a JSON-RPC endpoint for the chain the tender ran on.

```bash
pip install -r requirements.txt
python verify_tep.py package.zip --rpc <RPC URL> --chain-id <id> --tx <anchor tx hash> \
  --contract <anchor contract> --procure-contract <procurement contract>
```

Take both contract addresses from a source other than the package, such as the operator's published deployment record. `chain_context.json` names them, but a package supplier could name its own contracts, so the on-chain steps are reported as `not_run` until you pass them.

Each step is `passed`, `failed`, `not_applicable` or `not_run`. The overall result is `VERIFIED` (exit 0) only when every step passed or was not applicable; `FAILED` (exit 1) when any step failed; and `INCOMPLETE` (exit 2) when nothing failed but a step did not run, for example an offline run or an unreachable, timed-out or rate-limited RPC endpoint. An RPC failure is not evidence about the package, so it never makes a step `failed`. `--json` also lists the steps not run.
Public Flare RPCs cap `eth_getLogs` ranges; `--log-span` (default 30 blocks) splits the search.

## What it proves and what it does not

- Steps 1 to 8 check structural completeness: the required files for the schema version are present, unaltered and the only files.
- Steps 9 to 11 check that the package digest is anchored for this tender and version.
- Step 12 checks that the commit, reveal and award events the procurement contract emitted for the tender, from tender creation to the anchor block, are in the package with matching transaction, vendor, commitment, amount and award, and that each commitment's signature uses the passkey ID (`keyId`) recorded in its `BidCommitted` event. It does not reconcile every field of every record, and it does not re-read passkey registration history (`PasskeyRegistered`).
- Step 13 re-verifies each bid's passkey assertion against the public key in `passkeys.json`.

Malformed input fails a step and never stops the report: oversized archives (256 MiB total, 64 MiB per entry, checked before reading) and entries not stored or DEFLATE-compressed fail step 2, unreadable entries step 6, manifest entries without a name and hash step 3, and unparseable or wrongly typed JSON step 8. Step 13 is `not_applicable` for a tender without bids, or a simulated or local tender (`SIM-`/`LOCAL-`/no on-chain ID) whose commitments carry no signature. On an on-chain tender, unsigned commitments make step 13 `not_run` if none are signed and `failed` if mixed with signed ones; step 12 fails any commitment the contract recorded under a passkey ID without a matching signature.
- For a case-specific audit, pass `--chain-id`, `--tender` and `--version` from a source other than the package. Without them step 8 notes that the identity checked is the package's own claim, and a valid package for a different tender would still verify.
- It cannot detect an off-chain record (for example a governance note) removed before the package was generated, and it does not prove records are accurate, authorised or compliant.

`python -m unittest test_verify_tep` runs the offline tests.
