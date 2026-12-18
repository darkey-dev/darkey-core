//! Darkey core: encryption, data model and recovery phrase shared by every Darkey crate.
//!
//! Key hierarchy (see `docs/DESIGN.md`):
//! password / recovery phrase ─Argon2id─▶ KEK ─▶ vault master key ─▶ project key ─▶ secrets.
//! Every layer uses XChaCha20-Poly1305 with associated data that binds a ciphertext to its
//! vault, project and secret name.

mod aad;
pub mod crypto;
pub mod error;
pub mod model;
pub mod recovery;
pub mod vault;

pub use crypto::{KdfParams, Sealed};
pub use error::{Error, Result};
pub use recovery::RecoveryPhrase;
pub use vault::{NewVault, ProjectKey, Vault, VaultHeader};
