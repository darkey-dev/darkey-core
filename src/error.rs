use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("decryption failed: wrong key, or data was tampered with or moved")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error("system random generator unavailable")]
    Random,
    #[error("invalid recovery phrase: {0}")]
    InvalidRecoveryPhrase(&'static str),
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u8),
}

pub type Result<T> = std::result::Result<T, Error>;
