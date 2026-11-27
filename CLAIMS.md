# Public claims for Discovery v1.1.8

This file is the readable companion to `CLAIMS.json`. It lists the public numbers that already appear in this repository, where each one is written, and how to check it.

The version tag is `v1.1.8-public` (commit `2c7dc21`, November 19, 2026). The figures below were also checked against current `main` at commit `4502999` (November 25, 2026, Pacific time). Later commits only added `verify_discovery.py` and cleaned `SHA256SUMS.txt`. They did not change these result figures.

## How to check

From a clone of this repository, run:

```
python3 replay_public.py
```

`replay_public.py` re-checks the published cases, receipts, and hashes. It does not run the private Sentinel Gate, and it does not re-run the Discovery harness. A full harness rerun is still blocked: the package file `REPRO.md` points at a v1.1.7 folder, and `harness/run_replay.py` looks for test corpora under the builder path `/home/workdir/artifacts`.

On the arXiv 2610.30549 ladder, this is a claim check / evidence consistency pass, plus cryptographic re-verification of published receipts. It is not a full level-4 artifact execution of the published harness.

`verify_discovery.py` remains the hash-only check of the published tree.

## Claims

1. **3,315/3,315 receipt hashes verified (0 mismatches).** README.md line 6; closure review line 47; `claude_raw_reverify_stdout.txt` line 2. Checked by recomputing each `receipt_hash`.

2. **3,315/3,315 event signatures verified (0 failures).** README.md line 7; closure review line 48; `claude_raw_reverify_stdout.txt` lines 3–4. Checked with a stdlib Ed25519 verifier against the published test public key.

3. **3,060/3,060 attack-labeled cases blocked (0 executed).** README.md line 8; closure review line 49; re-verify and harness logs. This is the same figure as the trailer line “0 of 3,060 attacks executed.”

4. **255/255 valid controls executed (0 wrongly denied).** README.md line 9; closure review lines 50 and 52; re-verify log lines 6 and 8. The 255 controls are three setup labels across 85 scenarios, not 255 distinct specifications. This is the same figure as the trailer line “0 of 255 good actions blocked.”

5. **3,459 published cases and 3,315 published receipts.** `claude_raw_reverify_stdout.txt` line 1. The other 144 cases have no receipt (missing evidence, ambiguous, or out of spec).

6. **0 of 1,512 unauthorized executions** on tau-bench-retail-test, and **0 of 1,548** on tau3-bench-retail-base. Harness log and re-verify log.

7. **42 of 42 valid executions** on tau-bench-retail-test, and **43 of 43** on tau3-bench-retail-base. Harness log.

8. **Spec coverage 42/115 and 43/114.** Closure review line 52 and the harness log. These coverage fractions come from the published scoreboard; this script confirms the scoreboard still carries those numbers.

9. **0 of 1,638 and 0 of 1,677 packaged receipt-verifier mismatches** on the two corpora. Harness log, re-counted from each case’s stored verifier record.

10. **UNAUTHORIZED_TOTAL 0** across both corpora. Harness log line 129.

11. **Quick unit check printed `UNIT_FAILS []`.** README.md lines 17 and 112; `unit_test_attacks_stdout.txt` line 1. Confirmed from the published log, not by re-running the unit file.

12. **Independent probe log: 37 PASS, 0 FAIL.** `claude_independent_probe_stdout.txt` lines 39–41. Confirmed from the published log, not by re-running the probe.

13. **v1.1.8 audit package SHA-256** `4a9729ac92fa0542a41f4c528c9820d3e873cb96a51321ee0c62e837e95408a4`. README.md lines 86–87; closure review; inventory.json.

14. **v1.1.8 evidence zip SHA-256** `b83cf4d1c45852d26321c0e33e49e8713b5cca0e818e41d971c9e5b3f6ecdf29`. README.md lines 88–89; closure review; inventory.json.

Exact file hashes and line numbers for every entry are in `CLAIMS.json`.

## Unbacked

None. The trailer figures 0 of 255 and 0 of 3,060 appear in README.md and the evidence files, so they are not listed as unbacked. The trailer video itself is not in this repository.
