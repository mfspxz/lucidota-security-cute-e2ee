# cute-e2ee (sec-001) — organelle mapping decisions

Decomposition reviewed 2026-10-10 under the corrected doctrine
(decompose ACTUAL capabilities; map-or-design per unit, justified).

## Capability units found (from src/lib.rs, 340 lines)

| Unit | Source | Organelle op(s) | Decision |
|---|---|---|---|
| X25519 keypair generation | `Keypair::generate` / `SecretKey::generate` | `keygen` | **Bespoke** (`ce`). Key generation bound to this crate's envelope formats (SEAL_VERSION 0x01 wire format, BLAKE3 KDF domain `cute-e2ee-seal-v1`) — not a generic key service. No ref organelle generates keys. |
| Asymmetric sealed box (ephemeral X25519 + ChaCha20-Poly1305) | `seal`, `open` | `seal_box`, `open_box` | **Bespoke** (`ce`). Domain-specific NaCl-style sealed boxes with this crate's wire format and fail-closed version-byte checks (A1/A4 in the red-team battery pin them). No ref organelle does public-key encryption. |
| Symmetric envelope (ChaCha20-Poly1305, 256-bit key) | `secretbox_seal`, `secretbox_open` | `secretbox_seal`, `secretbox_open` | **Bespoke** (`ce`). Same reasoning — the 0x02 wire format with cross-protocol rejection is this crate's security property, shared with sec-012 backup encryption. |
| Public-key fingerprint (BLAKE3 of pubkey, base64) | `PublicKey::fingerprint` | `fingerprint` | **Bespoke** (`ce`). Human-comparable key identity bound to this crate's key encoding. |
| Raw BLAKE3 digest over bytes | `hash_bytes`, `hash_hex` | `hash_hex` | **Bespoke** (`ce`). Justification vs `ref-hash-seal`: that organelle hashes canonical JSON with sha256 and attaches a `sealed_at` timestamp attestation — a "sealed claim" computation. This op is a raw BLAKE3 digest over arbitrary bytes (the shared primitive other security crates call natively: provenance, airgap, backup). Different algorithm, different input model (bytes, not JSON), no attestation. Not the same computation. |
| Key serialization (`to_base64`/`from_base64`) | `SecretKey`, `PublicKey` | — (subsumed) | **Deliberate non-op.** The organelle's wire format IS base64 strings; serialization is subsumed by the op boundaries, not independently callable. Recorded so the omission is visible. |

## Why one organelle, not two

The hash op and the envelope ops share one indivisible core: the audited
primitive set (X25519/ChaCha20-Poly1305/BLAKE3, zeroize) and the key
encodings. Splitting `hash_hex` into its own organelle would duplicate the
crate boundary for no state or authority gain. One organelle (`ce`), seven
ReadOnly ops.

## Known duplication: sec-organelles `sl`

`sec-organelles` (sec-013) already deploys a `seal` organelle (codon `sl`)
with near-identical ops (keygen/seal_box/open_box/secretbox_*/fingerprint).
This is REAL duplication, recorded honestly:
- `ce` = primitive/library-native boundary — the crypto as the crate defines it.
- `sl` = pre-existing service-level deployment, composed with `vf`
  (fail-closed verification incl. provenance-chain checks) in sec-013.
Both pass the six aspects; both stay (archive-don't-delete). Consolidation
(`sl` delegating to `ce`) is queued future work, not this wave.

## Reference-organelle check (all 12 considered)

- `ref-hash-seal`: different computation (see hash row above). Not adopted.
- `ref-kv-store`, `ref-file-cas`, `ref-json-validate`, `ref-text-transform`,
  `ref-ledger-append`, `ref-notify`, `ref-time-oracle`, `ref-geo-point`,
  `ref-http-fetch`, `ref-scrape-extract`, `ref-model-call`: no overlap.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Security notes (capability names only — no key material, no KDF details)

- Key material arrives per-call as base64, is zeroized after use
  (`SecretKey` is `ZeroizeOnDrop`; symmetric key buffers zeroized explicitly).
- Nothing is persisted, nothing is read from env, manifests carry capability
  names only. `keygen` output carries a fresh secret key — that is the op's
  declared contract, and the receipt records hashes, not values.
- Crypto doctrine honored: X25519 / ChaCha20-Poly1305 / BLAKE3 are audited
  primitives; no homebrew crypto anywhere in the computation.

## Execution facts

- ReadOnly, Proven (deterministic over audited primitives; randomness from OS getrandom).
- No fs, no network, no secrets persisted. Stateless: suspend = no-op, kill = drop.
- Envelope: 1 cpu / 256 MB / 60 s wall-time.
- Receipts: content-addressed sha256, chained; `verify_chain` green in tests.
