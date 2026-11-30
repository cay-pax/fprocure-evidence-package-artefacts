# F-Procure Tender Evidence Package: reproducibility artefacts

Artefacts for the paper *From Tamper-Evident Execution to Portable Procurement Assurance: Tender Evidence Packages and Independent Verification in F-Procure* (P. Ola and V. Muñoz Albornoz). The repository holds the package specification, the standalone verifier, every evaluated package with its anchor record, the scripts that produced them, the raw results and the scripts behind the reconciled counts in the paper.

All tenders, vendors, amounts and credentials are synthetic. Rounds 1 and 2 ran on a **local Anvil chain (chain ID 31337)**. The Coston2 live run, the July baseline and the ProofRails anchor test ran on **Coston2, Flare's public test network (chain ID 114)**; Coston2 is not a production network and its tokens have no monetary value.

## Names used in the paper and here

| Name | What it is | Where |
|---|---|---|
| Round 1 | Local chain, schema 1.0.0, 10 scenarios, 88 negative cases | [round1/](round1/) |
| Round 2 | Local chain, schema 1.1.0, 12 scenarios, 210 negative cases | [round2/](round2/) |
| Coston2 live run | Second contract version on Coston2, 22 scenarios, 345 negative cases (337 applicable) | [coston2-live/](coston2-live/) |
| July baseline | First contract version on Coston2 (July 2026); on-chain references only, the archive was not preserved | [coston2/REFERENCES.md](coston2/REFERENCES.md) |
| ProofRails anchor test | Minimal synthetic package anchored on Coston2 by ProofRails (23 November 2026) | [coston2/package-to-anchor-2026-11-23/](coston2/package-to-anchor-2026-11-23/) |
| Round-1 verifier | Ten-step verifier, exactly as used in round 1 | [round1/verifier/](round1/verifier/) |
| Round-2 verifier | Thirteen-step verifier, exactly as used in round 2 | [round2/verifier/](round2/verifier/) |
| Hardened verifier | Current thirteen-step verifier, used for the Coston2 live run; use it for new verification | [verifier/](verifier/) |

Both local rounds and the Coston2 live run use the **second contract version** (tender-bound evidence anchor). The July baseline used the first (event-only anchor).

## Where each result in the paper comes from

Section numbers refer to the submitted manuscript.

| Paper | Files |
|---|---|
| §3.3, Table 1, Figure 2 (package contents, canonicalisation) | [SPECIFICATION.md](SPECIFICATION.md) |
| §3.4, Table 2 (anchor designs) | [SPECIFICATION.md](SPECIFICATION.md) (contract interfaces) |
| §3.5, Figure 3, Appendix C (verification procedure, usage) | [verifier/](verifier/) |
| §4.3, Table 3 (scenarios) | `round*/results/scenario_results.json`, [coston2-live/README.md](coston2-live/README.md), `coston2-live/results/scenario_results.json` |
| §4.4 (tamper and boundary tests) | `round*/scripts/tamper_matrix.py`, `coston2-live/scripts/tamper_matrix.py` |
| §5.1 (evidence generation) | `round*/results/scenario_results.json`, `round*/results/app_side_results.json`, `coston2-live/results/receipts.json` |
| §5.2 (independent verification) | `T0` rows of `round*/results/tamper_results.json` and `coston2-live/results/tamper_results.json`; [verifier/rerun/](verifier/rerun/); [reproduction/clean-run/](reproduction/clean-run/); [coston2/](coston2/) |
| §5.3, Tables 4 and 5, Figure 4 (negative cases) | `round2/results/tamper_results.json`, `coston2-live/results/tamper_results.json`; applicable / not-applicable / confounded counts in [reproduction/negative-cases/](reproduction/negative-cases/) |
| §5.4 (omission) | Round 1: `round1/packages/S05_v2_after_omission.zip`; S11 and S12 packages in `round2/` and `coston2-live/` |
| §5.4 (regeneration, byte reproduction) | `unchanged_regeneration` in `round2/results/scenario_results.json`, `round2/packages/S02_v2_changed.zip`, `round1/packages/S03_regenerated_unanchored.zip`; [reproduction/zip-rebuild/](reproduction/zip-rebuild/) |
| Appendix A (Coston2 references) | [coston2/REFERENCES.md](coston2/REFERENCES.md), [coston2-live/README.md](coston2-live/README.md), `coston2-live/results/receipts.json` |
| Appendix B (sample package) | `round2/packages/S03.zip` and `S03.anchor.json` |
| Appendix D (timings) | `timings_ms` in `round1/results/scenario_results.json` |

## Quick start (no blockchain needed)

```bash
cd verifier
pip install -r requirements.txt
python -m unittest test_verify_tep          # 50 offline tests
python verify_tep.py ../round2/packages/S03.zip
```

Without `--rpc`, steps 1–8 and 13 run from the archive alone and steps 9–12 are `not_run`, so the result is `INCOMPLETE` (exit 2). Each package's SHA-256 should equal `package_hash` in its `.anchor.json`.

## Full verification (on-chain steps)

```bash
python verify_tep.py PACKAGE.zip --rpc <JSON-RPC URL> --chain-id <id> --tx <anchor tx> \
  --contract <anchor contract> --procure-contract <procurement contract>
```

Take both contract addresses from the operator's deployment record, not from the package. For the Coston2 live run they are in [coston2-live/README.md](coston2-live/README.md), and that README gives a complete command for package S03. For the round-2 packages they are in each `.anchor.json` and exist only on the local chain used for the evaluation.

## Result vocabulary

The hardened verifier reports each step as `passed`, `failed`, `not_applicable` (for example step 13 for a tender without bids) or `not_run` (inputs missing, a prerequisite failed or the JSON-RPC endpoint did not answer). The overall result is:

| Result | Exit | Meaning |
|---|---|---|
| `VERIFIED` | 0 | Every step passed or was not applicable |
| `FAILED` | 1 | At least one step failed |
| `INCOMPLETE` | 2 | Nothing failed, but at least one step did not run (for example an offline run) |

**Reading the raw results.** The files in `round*/results/` and `coston2-live/results/` are kept exactly as produced by the verifier versions that ran them. They use the earlier vocabulary: `"result": "passed"` for a run in which no step failed, and `skipped` for a step that did not run or did not apply. Releases up to v1.1.0 reported such runs as an overall pass; read a raw `passed` with skipped steps as `INCOMPLETE`, or as `VERIFIED` only if the skipped step was step 13 on a package with no passkey-signed bids. [verifier/rerun/](verifier/rerun/) holds the same packages re-run with the v1.2.0 result model, and [reproduction/verifier-1.4.0/](reproduction/verifier-1.4.0/) the re-run with the v1.4.0 verifier; no step outcome changed in either.

**Negative-case counts.** In the raw matrices a "rejected" count includes every run. The paper counts only applicable cases: in the Coston2 live run the four bid cases (T11–T14) have nothing to alter in S13 (no bids) and S14 (no reveals), so 337 of 345 runs are applicable, and all 337 were rejected. In three cases per round, S11's intended step (12) already fails unmodified, so those rejections are not credited to the mutation. [reproduction/negative-cases/](reproduction/negative-cases/) derives these counts from the raw files.

## Re-running the evaluation

The scripts in `round*/scripts/` and `coston2-live/scripts/` are kept exactly as run, including the absolute paths of the evaluation machine. They need an F-Procure checkout (proprietary, not included), a local Supabase stack and, for the local rounds, Anvil with the second contract version deployed:

| Run | F-Procure commit | Verifier |
|---|---|---|
| Round 1 | `7b87438` | Round-1 verifier (ten steps) |
| Round 2 | `60ca660` | Round-2 verifier (13 steps; F-Procure commit `5160598`) |
| Coston2 live run | `b3c5b31` | Hardened verifier (F-Procure commit `a8aac0a`) |

`run_scenarios.ts` and `run.ts` (Deno) drive the platform's backend functions for each scenario and export each package. `tamper_matrix.py` builds the negative cases and runs the standalone verifier. `app_side.py` exercises the platform's built-in verifier. Test wallets on the local chain are derived from Anvil's public development mnemonic; the passwords in the scripts are local-only test values, and every other key is read from the environment. No real credentials are included.

The hardened verifier, compared with the round-2 verifier, accepts only stored or DEFLATE entries, enforces archive size limits before reading (256 MiB in total, 64 MiB per entry), rejects non-string tender IDs, has stricter step-12 identity checks, and fails a step instead of crashing or skipping on malformed archives, manifests, JSON, passkey fields or chain IDs. On the 14 round-2 packages it gives the same results as the round-2 verifier: 13 of 14 unmodified packages pass and all 210 negative cases are rejected.

## What verification proves

It proves package integrity and correspondence with the ledger anchor. It also proves that every procurement-contract event for the tender is in the package, and that each bid's passkey assertion is valid for the key recorded in the package. It does **not** prove that off-chain records (for example governance notes) are complete, or that records are accurate, authorised or compliant. Scenario S12 demonstrates this.

## Licence

- Verifier, scripts and other source code: [MIT](LICENSES/MIT.txt).
- Specification, documentation, packages and results: [CC BY 4.0](LICENSES/CC-BY-4.0.txt).

See [LICENSE](LICENSE). Please cite the paper; [CITATION.cff](CITATION.cff) gives the artefact citation.
