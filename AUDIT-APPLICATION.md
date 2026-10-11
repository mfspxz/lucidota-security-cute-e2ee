# AUDIT-APPLICATION — cute-e2ee (sec-001)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## R-1 (instance-only fix claims; one book)
N/A — no fix-verification claims exist in this repo.

## R-2 (honest bounds)
**Applied.** Wrote `BOUNDS.md`: catches (AEAD tamper rejection, version-byte
confusion resistance, malformed-key rejection) vs documented residuals (no
forward secrecy with static keys, traffic analysis, key management, endpoint
compromise, non-PQ X25519). Hardening past the bound is frozen.

## R-3 (out-of-band head)
N/A — no hash-chained log. Marker in `oob-heads/cute-e2ee.json`.

## R-4 (backlog triage)
**Applied.** No standing findings against this crate. Backlog empty.

## R-5 (signature games best-effort)
N/A — no signature/denylist/strip logic in this crate. (The version byte is
a protocol discriminator, not a denylist.)

## R-6 (detector + consumer + gate)
N/A — no detectors. Decryption failures are returned as `Err` to the caller,
which is the enforcement (fail-closed API), not a tripwire.

## R-7 (property vs change-detection tests)
**Partially applied.** Policy in `TEST-POLICY.md`. This repo's 13 tests are
property tests over the public API (round-trip, tamper-rejection,
cross-protocol confusion) — no change-detection tests, no gap-pinning.
Individual `// PROPERTY:` annotation is a LOW backlog item; no expectation
rewritten in this pass.

## R-8 (honest signing / unsigned provenance)
N/A — this repo makes no provenance claims. Primitives are named
(X25519/ChaCha20-Poly1305/BLAKE3) with their crates — no "audited by us"
implication beyond the libraries' own audits.

## R-9 (frozen schemas)
N/A — no claim log; `E2eeError` is a closed enum.

## R-10 (record in the same motion)
N/A — pure computation library; no event log to keep.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: constant-time behavior on this CPU relied on from upstream
crates, not measured here.

## R-12 (no unsourced footnotes)
**Applied.** "Audited, no homebrew crypto" in module docs refers to the
upstream crates (x25519-dalek, chacha20poly1305, blake3), stated plainly.
No oral footnotes.

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10)
`cargo test -p cute-e2ee`: 16 passed, 0 failed (13 lib + 3 organelle)

## Wont-fix list (R-4)
None. No standing findings.

## Re-attack wave, lane 2 (2026-10-10)
Mutated re-attack (redteam/tests/reattack_wave2.rs): A1 cross-protocol 12/12 rejected (0/1/4096B, both directions, version lies); A2 key-confusion 20/20 rejected (10 asym + 10 sym); A3 bit-flip 0/81 decrypted (8 masks + double-bit, 9 regions); A4 version-lie 11/11 rejected; A14 malformed keys 10/10 rejected. All HELD — promote toward class closure.

## BRUTAL-AUDIT ROLLOUT ROUND 2 — LANE 1 (2026-10-10)

**Scope:** resolve organelle-host/hmac build collision + CallOk API fallout.
**Pin strategy:** hmac 0.12.1 estate-wide — see `~/workspace/dogfood/audit/rollout/HMAC-PIN-STRATEGY.md`.

**This repo:**
- Commit(s): ddd6c50
- Tests: 16/16
- Change: CallOk API: X[".."] => X.output[".."].
- Method: mechanical, test-only, zero behavior change. Selective staging; lane WIP (if any) left untouched.
