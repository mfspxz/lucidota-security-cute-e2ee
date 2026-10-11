# BOUNDS — cute-e2ee (sec-001)

**Date:** 2026-10-10 (brutal-audit R-2). Primitives: X25519 (x25519-dalek),
ChaCha20-Poly1305 (chacha20poly1305, RFC 8439), BLAKE3, zeroize. No homebrew
crypto — audited libraries only.

## What this crate catches

- Confidentiality + integrity of sealed payloads: any bit-flip anywhere in
  the envelope kills decryption (attack A3: 0 of 2N flips decrypted).
- Cross-protocol confusion: version byte stops seal↔secretbox confusion (A1, A4).
- Attacker-key vs victim-ciphertext confusion (A2).
- Malformed key encodings rejected, never panic (A14).

## What it does NOT catch (documented residuals)

- **No forward secrecy:** static X25519 keys. Compromise of the recipient's
  secret key decrypts all past sealed boxes. If forward secrecy is needed,
  rotate keys or layer a ratchet — out of scope here.
- **Traffic analysis:** envelope lengths and timing are visible. Padding is
  the caller's job.
- **Key management:** generation, storage, distribution, and rotation of keys
  are the caller's responsibility. This crate does not solve key distribution.
- **Endpoint compromise:** if either endpoint is owned, the crypto is moot.
- **Quantum:** X25519 is not post-quantum. Documented, not mitigated.

## UNKNOWN (R-11)

- Constant-time behavior of the underlying crates on this specific CPU: relied
  on from the audited libraries, not measured here.
