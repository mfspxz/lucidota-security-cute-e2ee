//! sec-001 E2EE library.
//!
//! Primitives (audited, no homebrew crypto):
//! - Key agreement: X25519 (x25519-dalek)
//! - AEAD: ChaCha20-Poly1305 (chacha20poly1305, RFC 8439)
//! - KDF/labeling: BLAKE3
//! - Zeroization: zeroize
//!
//! Two envelopes:
//! - `seal`/`open`: asymmetric sealed box to a recipient public key
//!   (ephemeral X25519 + ChaCha20-Poly1305, like NaCl sealed boxes).
//! - `secretbox_seal`/`secretbox_open`: symmetric envelope with a 256-bit key.
//!
//! Wire format (sealed box):
//! ```text
//! 0x01 | ephemeral_pubkey(32) | nonce(12) | ciphertext+tag
//! ```
//! The AEAD key = BLAKE3("cute-e2ee-seal-v1" || ephemeral_pub || recipient_pub || dh_shared).

use base64::prelude::*;
use blake3::Hasher;
use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng},
    ChaCha20Poly1305, Nonce,
};
use thiserror::Error;
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub mod organelle;

const SEAL_VERSION: u8 = 0x01;
const SYM_VERSION: u8 = 0x02;
const KDF_DOMAIN_SEAL: &[u8] = b"cute-e2ee-seal-v1";

#[derive(Error, Debug, PartialEq, Eq)]
pub enum E2eeError {
    #[error("bad envelope format")]
    BadFormat,
    #[error("decryption failed (wrong key or tampered ciphertext)")]
    DecryptFailed,
    #[error("bad key encoding")]
    BadKey,
    #[error("rng failure")]
    Rng,
}

/// A 256-bit secret key. Zeroized on drop. Debug is redacted.
#[derive(ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    pub fn try_generate() -> Result<Self, E2eeError> {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).map_err(|_| E2eeError::Rng)?;
        Ok(Self(b))
    }
    pub fn generate() -> Self {
        // audit-allow: panic-path entropy exhaustion is unrecoverable; abort is the fail-closed action
        Self::try_generate().expect("getrandom failed")
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn to_base64(&self) -> String {
        BASE64_STANDARD.encode(self.0)
    }
    pub fn from_base64(s: &str) -> Result<Self, E2eeError> {
        let mut raw = BASE64_STANDARD.decode(s).map_err(|_| E2eeError::BadKey)?;
        if raw.len() != 32 {
            return Err(E2eeError::BadKey);
        }
        let mut b = [0u8; 32];
        b.copy_from_slice(&raw);
        raw.zeroize();
        Ok(Self(b))
    }
    pub fn public_key(&self) -> PublicKey {
        PublicKey(XPublic::from(&StaticSecret::from(self.0)).to_bytes())
    }
    fn as_static(&self) -> StaticSecret {
        StaticSecret::from(self.0)
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretKey([REDACTED])")
    }
}

/// A 256-bit public key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    pub fn to_base64(&self) -> String {
        BASE64_STANDARD.encode(self.0)
    }
    pub fn from_base64(s: &str) -> Result<Self, E2eeError> {
        let raw = BASE64_STANDARD.decode(s).map_err(|_| E2eeError::BadKey)?;
        if raw.len() != 32 {
            return Err(E2eeError::BadKey);
        }
        let mut b = [0u8; 32];
        b.copy_from_slice(&raw);
        Ok(Self(b))
    }
    /// Stable, human-comparable fingerprint (BLAKE3 of the public key, base64).
    pub fn fingerprint(&self) -> String {
        BASE64_STANDARD.encode(blake3::hash(&self.0).as_bytes())
    }
}

pub struct Keypair {
    pub secret: SecretKey,
    pub public: PublicKey,
}

impl Keypair {
    pub fn try_generate() -> Result<Self, E2eeError> {
        let secret = SecretKey::try_generate()?;
        let public = secret.public_key();
        Ok(Self { secret, public })
    }
    pub fn generate() -> Self {
        // audit-allow: panic-path entropy exhaustion is unrecoverable; abort is the fail-closed action
        Self::try_generate().expect("getrandom failed")
    }
}

fn kdf_seal(ephemeral_pub: &[u8; 32], recipient_pub: &[u8; 32], shared: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(KDF_DOMAIN_SEAL);
    h.update(ephemeral_pub);
    h.update(recipient_pub);
    h.update(shared);
    *h.finalize().as_bytes()
}

fn fresh_nonce() -> Result<[u8; 12], E2eeError> {
    let mut n = [0u8; 12];
    getrandom::getrandom(&mut n).map_err(|_| E2eeError::Rng)?;
    Ok(n)
}

/// Seal `plaintext` to `recipient`. Anyone can seal; only the recipient can open.
pub fn seal(recipient: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>, E2eeError> {
    // EphemeralSecret has no fallible constructor; OsRng aborts the process on
    // entropy failure, which is the fail-closed action (no key material produced).
    // audit-allow: panic-path OsRng failure mode is process abort, never silent fallback
    let ephemeral = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = XPublic::from(&ephemeral);
    let shared = ephemeral
        .diffie_hellman(&XPublic::from(recipient.0))
        .to_bytes();
    let key = kdf_seal(&eph_pub.to_bytes(), &recipient.0, &shared);
    // audit-allow: panic-path new_from_slice is infallible for a 32-byte key by construction
    let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("key len");
    let nonce_bytes = fresh_nonce()?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| E2eeError::Rng)?;
    let mut out = Vec::with_capacity(1 + 32 + 12 + ct.len());
    out.push(SEAL_VERSION);
    out.extend_from_slice(&eph_pub.to_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a sealed box. Fails closed on any tampering or wrong key.
pub fn open(own: &SecretKey, sealed: &[u8]) -> Result<Vec<u8>, E2eeError> {
    if sealed.len() < 1 + 32 + 12 + 16 || sealed[0] != SEAL_VERSION {
        return Err(E2eeError::BadFormat);
    }
    let mut eph = [0u8; 32];
    eph.copy_from_slice(&sealed[1..33]);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&sealed[33..45]);
    let ct = &sealed[45..];
    let recipient_pub = own.public_key().0;
    let shared = own.as_static().diffie_hellman(&XPublic::from(eph)).to_bytes();
    let key = kdf_seal(&eph, &recipient_pub, &shared);
    // audit-allow: panic-path new_from_slice is infallible for a 32-byte key by construction
    let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("key len");
    cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ct)
        .map_err(|_| E2eeError::DecryptFailed)
}

/// Symmetric envelope: ChaCha20-Poly1305 under a 256-bit key.
/// Wire: 0x02 | nonce(12) | ciphertext+tag. Used by sec-012 backup encryption.
pub fn secretbox_seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, E2eeError> {
    // audit-allow: panic-path new_from_slice is infallible for a 32-byte key by construction
    let cipher = ChaCha20Poly1305::new_from_slice(key).expect("key len");
    let nonce_bytes = fresh_nonce()?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|_| E2eeError::Rng)?;
    let mut out = Vec::with_capacity(1 + 12 + ct.len());
    out.push(SYM_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn secretbox_open(key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, E2eeError> {
    if sealed.len() < 1 + 12 + 16 || sealed[0] != SYM_VERSION {
        return Err(E2eeError::BadFormat);
    }
    // audit-allow: panic-path new_from_slice is infallible for a 32-byte key by construction
    let cipher = ChaCha20Poly1305::new_from_slice(key).expect("key len");
    cipher
        .decrypt(Nonce::from_slice(&sealed[1..13]), &sealed[13..])
        .map_err(|_| E2eeError::DecryptFailed)
}

/// BLAKE3 hash of arbitrary data (shared primitive for provenance/airgap/backup).
pub fn hash_bytes(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

pub fn hash_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let kp = Keypair::generate();
        let msg = b"hello sealed world";
        let sealed = seal(&kp.public, msg).unwrap();
        assert_eq!(open(&kp.secret, sealed.as_slice()).unwrap(), msg);
    }

    #[test]
    fn wrong_key_fails() {
        let a = Keypair::generate();
        let b = Keypair::generate();
        let sealed = seal(&a.public, b"secret").unwrap();
        assert_eq!(open(&b.secret, &sealed), Err(E2eeError::DecryptFailed));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let kp = Keypair::generate();
        let mut sealed = seal(&kp.public, b"tamper me").unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert_eq!(open(&kp.secret, &sealed), Err(E2eeError::DecryptFailed));
    }

    #[test]
    fn tampered_ephemeral_pub_fails() {
        let kp = Keypair::generate();
        let mut sealed = seal(&kp.public, b"tamper me").unwrap();
        sealed[5] ^= 0xFF;
        assert_eq!(open(&kp.secret, &sealed), Err(E2eeError::DecryptFailed));
    }

    #[test]
    fn truncated_envelope_rejected() {
        let kp = Keypair::generate();
        let sealed = seal(&kp.public, b"short").unwrap();
        assert_eq!(open(&kp.secret, &sealed[..20]), Err(E2eeError::BadFormat));
        assert_eq!(open(&kp.secret, &[]), Err(E2eeError::BadFormat));
    }

    #[test]
    fn bad_version_rejected() {
        let kp = Keypair::generate();
        let mut sealed = seal(&kp.public, b"v").unwrap();
        sealed[0] = 0xFF;
        assert_eq!(open(&kp.secret, &sealed), Err(E2eeError::BadFormat));
    }

    #[test]
    fn seals_are_randomized() {
        let kp = Keypair::generate();
        let a = seal(&kp.public, b"same").unwrap();
        let b = seal(&kp.public, b"same").unwrap();
        assert_ne!(a, b, "nonces must be fresh per seal");
    }

    #[test]
    fn key_serialization_roundtrip() {
        let kp = Keypair::generate();
        let s = kp.secret.to_base64();
        let back = SecretKey::from_base64(&s).unwrap();
        assert_eq!(back.public_key(), kp.public);
        let p = kp.public.to_base64();
        assert_eq!(PublicKey::from_base64(&p).unwrap(), kp.public);
    }

    #[test]
    fn bad_key_encoding_rejected() {
        assert_eq!(SecretKey::from_base64("!!!").map(|k| k.public_key()).unwrap_err(), E2eeError::BadKey);
        assert_eq!(
            SecretKey::from_base64(&BASE64_STANDARD.encode([0u8; 16])).map(|k| k.public_key()).unwrap_err(),
            E2eeError::BadKey
        );
    }

    #[test]
    fn secret_not_in_debug() {
        let sk = SecretKey::generate();
        let d = format!("{:?}", sk);
        assert!(!d.contains(&sk.to_base64()));
        assert!(d.contains("REDACTED"));
    }

    #[test]
    fn fingerprint_stable_and_unique() {
        let a = Keypair::generate();
        let b = Keypair::generate();
        assert_eq!(a.public.fingerprint(), a.public.fingerprint());
        assert_ne!(a.public.fingerprint(), b.public.fingerprint());
    }

    #[test]
    fn secretbox_roundtrip_and_wrong_key() {
        let key = [7u8; 32];
        let sealed = secretbox_seal(&key, b"backup bytes").unwrap();
        assert_eq!(secretbox_open(&key, &sealed).unwrap(), b"backup bytes");
        assert_eq!(
            secretbox_open(&[8u8; 32], &sealed),
            Err(E2eeError::DecryptFailed)
        );
    }

    #[test]
    fn empty_plaintext_roundtrip() {
        let kp = Keypair::generate();
        let sealed = seal(&kp.public, b"").unwrap();
        assert_eq!(open(&kp.secret, &sealed).unwrap(), b"");
    }
}
