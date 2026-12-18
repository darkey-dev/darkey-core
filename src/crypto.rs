//! Primitives: XChaCha20-Poly1305 with context-bound associated data, and Argon2id key derivation.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const SALT_LEN: usize = 16;

/// A 256-bit symmetric key, wiped from memory on drop and never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; KEY_LEN];
        random_fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&self.0.into())
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Sealed> {
        let mut nonce = [0u8; NONCE_LEN];
        random_fill(&mut nonce)?;
        let ciphertext = self
            .cipher()
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::Encrypt)?;
        Ok(Sealed { nonce, ciphertext })
    }

    pub fn open(&self, sealed: &Sealed, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.cipher()
            .decrypt(
                &XNonce::from(sealed.nonce),
                Payload {
                    msg: &sealed.ciphertext,
                    aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::Decrypt)
    }

    /// Encrypts another key under this one (envelope encryption).
    pub fn wrap(&self, key: &Key, aad: &[u8]) -> Result<Sealed> {
        self.seal(key.as_bytes(), aad)
    }

    pub fn unwrap_key(&self, sealed: &Sealed, aad: &[u8]) -> Result<Key> {
        let bytes = self.open(sealed, aad)?;
        let arr: [u8; KEY_LEN] = bytes.as_slice().try_into().map_err(|_| Error::Decrypt)?;
        Ok(Key(arr))
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key([redacted])")
    }
}

/// Nonce + ciphertext (with its 16-byte Poly1305 tag).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Argon2id cost parameters, stored next to the salt so they can be raised later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// 64 MiB, 3 passes, 1 lane.
    pub const RECOMMENDED: Self = Self {
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 1,
    };

    /// Deliberately weak; only for tests.
    #[doc(hidden)]
    pub const INSECURE_FOR_TESTS: Self = Self {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };
}

pub fn derive_key(secret: &[u8], salt: &[u8; SALT_LEN], params: KdfParams) -> Result<Key> {
    let p = argon2::Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| Error::Kdf(e.to_string()))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(secret, salt, &mut out)
        .map_err(|e| Error::Kdf(e.to_string()))?;
    Ok(Key::from_bytes(out))
}

pub fn random_salt() -> Result<[u8; SALT_LEN]> {
    let mut salt = [0u8; SALT_LEN];
    random_fill(&mut salt)?;
    Ok(salt)
}

pub(crate) fn random_fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let k = Key::generate().unwrap();
        let s = k.seal(b"sk-live-123", b"ctx").unwrap();
        assert_eq!(k.open(&s, b"ctx").unwrap().as_slice(), b"sk-live-123");
    }

    #[test]
    fn wrong_aad_or_key_fails() {
        let k = Key::generate().unwrap();
        let s = k.seal(b"secret", b"project-a").unwrap();
        assert!(k.open(&s, b"project-b").is_err());
        assert!(Key::generate().unwrap().open(&s, b"project-a").is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let k = Key::generate().unwrap();
        let mut s = k.seal(b"secret", b"").unwrap();
        s.ciphertext[0] ^= 1;
        assert!(k.open(&s, b"").is_err());
    }

    #[test]
    fn nonces_are_unique() {
        let k = Key::generate().unwrap();
        assert_ne!(
            k.seal(b"x", b"").unwrap().nonce,
            k.seal(b"x", b"").unwrap().nonce
        );
    }

    #[test]
    fn derive_is_deterministic_and_salted() {
        let salt = random_salt().unwrap();
        let p = KdfParams::INSECURE_FOR_TESTS;
        let a = derive_key(b"pw", &salt, p).unwrap();
        let b = derive_key(b"pw", &salt, p).unwrap();
        let c = derive_key(b"pw", &random_salt().unwrap(), p).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), c.as_bytes());
    }

    #[test]
    fn debug_never_leaks_key() {
        assert_eq!(format!("{:?}", Key::generate().unwrap()), "Key([redacted])");
    }
}
