//! 13-word recovery phrase built on BIP39.
//!
//! Words 1–12 are a standard BIP39 mnemonic (128 bits of entropy + BIP39's 4-bit checksum).
//! Word 13 is Darkey-specific: 3 bits of format version + an 8-bit SHA-256 checksum over the
//! version and entropy, so a typo in any word is caught and the format can evolve.

use bip39::{Language, Mnemonic};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::random_fill;
use crate::error::{Error, Result};

pub const WORD_COUNT: usize = 13;
pub const ENTROPY_LEN: usize = 16;
const VERSION: u8 = 1;
const LANGUAGE: Language = Language::English;

/// The words, wiped from memory on drop. Shown to the user once, never stored.
pub struct RecoveryPhrase(Zeroizing<String>);

impl RecoveryPhrase {
    pub(crate) fn generate() -> Result<(Self, Zeroizing<[u8; ENTROPY_LEN]>)> {
        let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
        random_fill(entropy.as_mut())?;
        Ok((Self::from_entropy(&entropy)?, entropy))
    }

    fn from_entropy(entropy: &[u8; ENTROPY_LEN]) -> Result<Self> {
        let mnemonic = Mnemonic::from_entropy_in(LANGUAGE, entropy)
            .map_err(|_| Error::InvalidRecoveryPhrase("bad entropy"))?;
        let extra = ((VERSION as u16) << 8) | checksum(VERSION, entropy) as u16;
        let mut words = Zeroizing::new(mnemonic.words().collect::<Vec<_>>().join(" "));
        words.push(' ');
        words.push_str(LANGUAGE.word_list()[extra as usize]);
        Ok(Self(words))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Accepts any spacing and letter case. Returns the 128-bit entropy.
    pub fn parse(phrase: &str) -> Result<Zeroizing<[u8; ENTROPY_LEN]>> {
        let lower = Zeroizing::new(phrase.to_lowercase());
        let words: Vec<&str> = lower.split_whitespace().collect();
        if words.len() != WORD_COUNT {
            return Err(Error::InvalidRecoveryPhrase("expected 13 words"));
        }
        let last = LANGUAGE
            .find_word(words[12])
            .ok_or(Error::InvalidRecoveryPhrase("unknown word"))?;
        let version = (last >> 8) as u8;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let first12 = Zeroizing::new(words[..12].join(" "));
        let mnemonic = Mnemonic::parse_in_normalized(LANGUAGE, &first12)
            .map_err(|_| Error::InvalidRecoveryPhrase("unknown word or bad checksum"))?;
        let (raw, len) = mnemonic.to_entropy_array();
        let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
        if len != ENTROPY_LEN {
            return Err(Error::InvalidRecoveryPhrase("bad entropy length"));
        }
        entropy.copy_from_slice(&raw[..ENTROPY_LEN]);
        if checksum(version, &entropy) != (last & 0xff) as u8 {
            return Err(Error::InvalidRecoveryPhrase("bad checksum"));
        }
        Ok(entropy)
    }
}

impl std::fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryPhrase([redacted])")
    }
}

fn checksum(version: u8, entropy: &[u8; ENTROPY_LEN]) -> u8 {
    let mut h = Sha256::new();
    h.update(b"darkey-recovery");
    h.update([version]);
    h.update(entropy);
    h.finalize()[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_13_bip39_words_and_roundtrips() {
        let (phrase, entropy) = RecoveryPhrase::generate().unwrap();
        let words: Vec<_> = phrase.as_str().split(' ').collect();
        assert_eq!(words.len(), 13);
        assert!(words.iter().all(|w| LANGUAGE.find_word(w).is_some()));
        assert_eq!(*RecoveryPhrase::parse(phrase.as_str()).unwrap(), *entropy);
    }

    #[test]
    fn parse_is_lenient_on_case_and_spacing() {
        let (phrase, entropy) = RecoveryPhrase::generate().unwrap();
        let messy = format!("  {}  ", phrase.as_str().to_uppercase().replace(' ', "   "));
        assert_eq!(*RecoveryPhrase::parse(&messy).unwrap(), *entropy);
    }

    #[test]
    fn rejects_wrong_count_and_typos() {
        // Fixed entropy keeps this deterministic: random input would slip past both
        // checksums once in 4096 runs.
        let phrase = RecoveryPhrase::from_entropy(&[7u8; ENTROPY_LEN]).unwrap();
        let mut words: Vec<String> = phrase.as_str().split(' ').map(String::from).collect();
        assert!(RecoveryPhrase::parse(&words[..12].join(" ")).is_err());

        let i = (0..11).find(|&i| words[i] != words[i + 1]).unwrap();
        words.swap(i, i + 1);
        assert!(RecoveryPhrase::parse(&words.join(" ")).is_err());
    }

    #[test]
    fn debug_never_leaks_words() {
        let (phrase, _) = RecoveryPhrase::generate().unwrap();
        assert_eq!(format!("{phrase:?}"), "RecoveryPhrase([redacted])");
    }
}
