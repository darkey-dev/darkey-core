//! Vault: master key wrapped twice (by the password and by the recovery phrase), and project keys
//! wrapped by the master key. One project = one key; secrets are bound to their project and name.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::aad;
use crate::crypto::{KdfParams, Key, SALT_LEN, Sealed, derive_key, random_salt};
use crate::error::Result;
use crate::recovery::RecoveryPhrase;

pub const FORMAT_VERSION: u8 = 1;

/// What is stored on disk / in the database. Contains no plaintext key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u8,
    pub vault_id: String,
    pub kdf: KdfParams,
    pub password_salt: [u8; SALT_LEN],
    pub master_by_password: Sealed,
    pub recovery_salt: [u8; SALT_LEN],
    pub master_by_recovery: Sealed,
}

/// An unlocked vault, holding the master key in memory.
#[derive(Debug)]
pub struct Vault {
    id: String,
    master: Key,
}

/// The output of [`Vault::create`]. Show `recovery_phrase` to the user once, then drop it.
#[derive(Debug)]
pub struct NewVault {
    pub header: VaultHeader,
    pub vault: Vault,
    pub recovery_phrase: RecoveryPhrase,
}

impl Vault {
    pub fn create(vault_id: &str, password: &str, kdf: KdfParams) -> Result<NewVault> {
        let master = Key::generate()?;
        let password_salt = random_salt()?;
        let recovery_salt = random_salt()?;
        let (recovery_phrase, entropy) = RecoveryPhrase::generate()?;

        let by_password = derive_key(password.as_bytes(), &password_salt, kdf)?;
        let by_recovery = derive_key(entropy.as_ref(), &recovery_salt, kdf)?;

        let header = VaultHeader {
            version: FORMAT_VERSION,
            vault_id: vault_id.to_owned(),
            kdf,
            password_salt,
            master_by_password: by_password.wrap(&master, &master_aad(vault_id, "password"))?,
            recovery_salt,
            master_by_recovery: by_recovery.wrap(&master, &master_aad(vault_id, "recovery"))?,
        };
        Ok(NewVault {
            header,
            vault: Vault {
                id: vault_id.to_owned(),
                master,
            },
            recovery_phrase,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// Creates a new project key and returns it with its wrapped form to store.
    pub fn new_project_key(&self, project_id: &str) -> Result<(ProjectKey, Sealed)> {
        let key = Key::generate()?;
        let wrapped = self.master.wrap(&key, &project_aad(&self.id, project_id))?;
        Ok((self.project_key(project_id, key), wrapped))
    }

    pub fn open_project_key(&self, project_id: &str, wrapped: &Sealed) -> Result<ProjectKey> {
        let key = self
            .master
            .unwrap_key(wrapped, &project_aad(&self.id, project_id))?;
        Ok(self.project_key(project_id, key))
    }

    fn project_key(&self, project_id: &str, key: Key) -> ProjectKey {
        ProjectKey {
            vault_id: self.id.clone(),
            project_id: project_id.to_owned(),
            key,
        }
    }
}

impl VaultHeader {
    pub fn unlock_with_password(&self, password: &str) -> Result<Vault> {
        let kek = derive_key(password.as_bytes(), &self.password_salt, self.kdf)?;
        self.unlock(&kek, &self.master_by_password, "password")
    }

    pub fn unlock_with_recovery(&self, phrase: &str) -> Result<Vault> {
        let entropy = RecoveryPhrase::parse(phrase)?;
        let kek = derive_key(entropy.as_ref(), &self.recovery_salt, self.kdf)?;
        self.unlock(&kek, &self.master_by_recovery, "recovery")
    }

    /// Re-wraps the master key only: no project key or secret is re-encrypted.
    pub fn change_password(&mut self, vault: &Vault, new_password: &str) -> Result<()> {
        let salt = random_salt()?;
        let kek = derive_key(new_password.as_bytes(), &salt, self.kdf)?;
        self.master_by_password =
            kek.wrap(&vault.master, &master_aad(&self.vault_id, "password"))?;
        self.password_salt = salt;
        Ok(())
    }

    fn unlock(&self, kek: &Key, wrapped: &Sealed, via: &str) -> Result<Vault> {
        if self.version != FORMAT_VERSION {
            return Err(crate::Error::UnsupportedVersion(self.version));
        }
        let master = kek.unwrap_key(wrapped, &master_aad(&self.vault_id, via))?;
        Ok(Vault {
            id: self.vault_id.clone(),
            master,
        })
    }
}

/// The key of one project. Agents scoped to this project only ever get secrets sealed by it.
#[derive(Debug)]
pub struct ProjectKey {
    vault_id: String,
    project_id: String,
    key: Key,
}

impl ProjectKey {
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    pub fn encrypt_secret(&self, name: &str, value: &str) -> Result<Sealed> {
        self.key.seal(value.as_bytes(), &self.secret_aad(name))
    }

    pub fn decrypt_secret(&self, name: &str, sealed: &Sealed) -> Result<Zeroizing<String>> {
        let bytes = self.key.open(sealed, &self.secret_aad(name))?;
        String::from_utf8(bytes.to_vec())
            .map(Zeroizing::new)
            .map_err(|_| crate::Error::Decrypt)
    }

    fn secret_aad(&self, name: &str) -> Vec<u8> {
        aad::build("secret", &[&self.vault_id, &self.project_id, name])
    }
}

fn master_aad(vault_id: &str, via: &str) -> Vec<u8> {
    aad::build("master-key", &[vault_id, via])
}

fn project_aad(vault_id: &str, project_id: &str) -> Vec<u8> {
    aad::build("project-key", &[vault_id, project_id])
}

#[cfg(test)]
mod tests {
    use super::*;

    const KDF: KdfParams = KdfParams::INSECURE_FOR_TESTS;

    #[test]
    fn full_flow_password_and_recovery() {
        let NewVault {
            header,
            vault,
            recovery_phrase,
        } = Vault::create("v1", "hunter2", KDF).unwrap();
        let (pk, wrapped) = vault.new_project_key("billing").unwrap();
        let secret = pk.encrypt_secret("STRIPE_KEY", "sk_live_abc").unwrap();

        for unlocked in [
            header.unlock_with_password("hunter2").unwrap(),
            header
                .unlock_with_recovery(recovery_phrase.as_str())
                .unwrap(),
        ] {
            let pk = unlocked.open_project_key("billing", &wrapped).unwrap();
            assert_eq!(
                pk.decrypt_secret("STRIPE_KEY", &secret).unwrap().as_str(),
                "sk_live_abc"
            );
        }
    }

    #[test]
    fn wrong_password_fails() {
        let new = Vault::create("v1", "hunter2", KDF).unwrap();
        assert!(new.header.unlock_with_password("hunter3").is_err());
    }

    #[test]
    fn change_password_keeps_data() {
        let NewVault {
            mut header, vault, ..
        } = Vault::create("v1", "old", KDF).unwrap();
        let (_, wrapped) = vault.new_project_key("p").unwrap();
        header.change_password(&vault, "new").unwrap();
        assert!(header.unlock_with_password("old").is_err());
        let v = header.unlock_with_password("new").unwrap();
        assert!(v.open_project_key("p", &wrapped).is_ok());
    }

    #[test]
    fn secrets_cannot_be_moved_between_projects_or_names() {
        let new = Vault::create("v1", "pw", KDF).unwrap();
        let (a, wrapped_a) = new.vault.new_project_key("a").unwrap();
        let (b, _) = new.vault.new_project_key("b").unwrap();
        let s = a.encrypt_secret("KEY", "value").unwrap();

        assert!(b.decrypt_secret("KEY", &s).is_err());
        assert!(a.decrypt_secret("OTHER", &s).is_err());
        // A project key blob can't be reused under another project id either.
        assert!(new.vault.open_project_key("b", &wrapped_a).is_err());
    }

    #[test]
    fn header_from_another_vault_id_fails() {
        let mut new = Vault::create("v1", "pw", KDF).unwrap();
        new.header.vault_id = "v2".into();
        assert!(new.header.unlock_with_password("pw").is_err());
    }

    #[test]
    fn header_serializes_without_plaintext() {
        let new = Vault::create("v1", "pw", KDF).unwrap();
        let json = serde_json::to_string(&new.header).unwrap();
        assert!(!json.contains("pw\""));
        let back: VaultHeader = serde_json::from_str(&json).unwrap();
        assert!(back.unlock_with_password("pw").is_ok());
    }
}
