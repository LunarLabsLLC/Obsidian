use obsidian_account::{AccountId, SecretKey};
use obsidian_crypto::Argon2Profile;
use obsidian_generator::MASTER_PASSWORD_POLICY;
use obsidian_vault::{AccountCredential, Protection, Unlock, VaultStore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{Kit, Open, Session, hex};
use crate::error::{AppError, AppResult};
use crate::platform::{files, keystore};

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub email: Option<String>,
    pub server: Option<String>,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub exists: bool,
    pub unlocked: bool,
    pub email: Option<String>,
    pub server: Option<String>,
    pub protection: &'static str,
    pub auto_lock_minutes: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KitView {
    pub account: String,
    pub secret_key: String,
    pub recovery_key: String,
    pub email: Option<String>,
    pub server: Option<String>,
}

impl Drop for KitView {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret_key.zeroize();
        self.recovery_key.zeroize();
    }
}

impl Session {
    fn profile_path(&self) -> std::path::PathBuf {
        self.dir.join("profile.json")
    }

    pub fn profile(&self) -> Profile {
        std::fs::read(self.profile_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    pub fn save_profile(&self, profile: &Profile) -> AppResult<()> {
        let bytes = serde_json::to_vec(profile).map_err(|e| AppError::Failed(e.to_string()))?;
        Ok(files::write_private(&self.profile_path(), &bytes, true)?)
    }

    pub fn status(&self) -> Status {
        let profile = self.profile();
        Status {
            exists: self.store_path().exists(),
            unlocked: self.is_unlocked(),
            email: profile.email,
            server: profile.server,
            protection: if self.secret_key_path().exists() || !self.keystore {
                "password-only"
            } else {
                "keystore"
            },
            auto_lock_minutes: super::settings::load(&self.dir).auto_lock_minutes,
        }
    }

    pub fn keep_secret_key(&self, account: &str, encoded: &str) -> AppResult<()> {
        if self.keystore && keystore::put(account, encoded, keystore::STORE_TIMEOUT) {
            let _ = std::fs::remove_file(self.secret_key_path());
            return Ok(());
        }
        let mut file = Zeroizing::new(encoded.as_bytes().to_vec());
        file.push(b'\n');
        Ok(files::write_private(&self.secret_key_path(), &file, true)?)
    }

    fn find_secret_key(&self, account: &str) -> Option<Zeroizing<String>> {
        if self.keystore
            && let Some(found) = keystore::get(account, keystore::LOAD_TIMEOUT)
        {
            return Some(found);
        }
        std::fs::read_to_string(self.secret_key_path())
            .ok()
            .map(Zeroizing::new)
    }

    pub fn forget_device(&self, account: &str) {
        let _ = std::fs::remove_file(self.store_path());
        let _ = std::fs::remove_file(self.secret_key_path());
        let _ = std::fs::remove_file(self.profile_path());
        if self.keystore {
            keystore::remove(account, keystore::LOAD_TIMEOUT);
        }
    }

    pub fn create_account(
        &self,
        password: &str,
        server: Option<&str>,
        email: Option<&str>,
    ) -> AppResult<KitView> {
        if self.store_path().exists() {
            return Err(AppError::Invalid(
                "a vault already exists on this device".to_owned(),
            ));
        }
        if server.is_some() != email.is_some() {
            return Err(AppError::Invalid(
                "enter both a server address and an email, or neither".to_owned(),
            ));
        }
        MASTER_PASSWORD_POLICY
            .check(password, &[])
            .map_err(|violation| AppError::Invalid(violation.to_string()))?;
        files::private_dir(&self.dir)?;
        let secret_key =
            SecretKey::generate().map_err(|_| AppError::Failed("no randomness".to_owned()))?;
        let created = self.create_store(password, &secret_key, server, email);
        if created.is_err()
            && let Ok(Some(account)) = VaultStore::account_id(&self.store_path())
        {
            self.forget_device(&hex(account.0));
        }
        created
    }

    fn create_store(
        &self,
        password: &str,
        secret_key: &SecretKey,
        server: Option<&str>,
        email: Option<&str>,
    ) -> AppResult<KitView> {
        let credential = AccountCredential {
            secret_key,
            password,
        };
        let mut store = VaultStore::create(
            &self.store_path(),
            Protection::Account(credential, Argon2Profile::Standard),
        )?;
        let account = VaultStore::account_id(&self.store_path())?
            .ok_or_else(|| AppError::Failed("the new vault has no account".to_owned()))?;
        let encoded = secret_key.encode(account);
        let recovery_key = store.create_recovery_key()?.encode();
        let account_hex = hex(account.0);
        self.keep_secret_key(&account_hex, &encoded)?;
        let kit = Kit {
            account: account_hex.clone(),
            password: Zeroizing::new(password.to_owned()),
            secret_key: Zeroizing::new(encoded.to_string()),
            recovery_key: Zeroizing::new(recovery_key.to_string()),
            email: email.map(str::to_owned),
            server: server.map(str::to_owned),
        };
        let view = KitView {
            account: account_hex.clone(),
            secret_key: encoded.to_string(),
            recovery_key: recovery_key.to_string(),
            email: kit.email.clone(),
            server: kit.server.clone(),
        };
        self.set_open(Open::new(store));
        *self
            .kit
            .lock()
            .map_err(|_| AppError::Failed("kit".to_owned()))? = Some(kit);
        Ok(view)
    }

    pub fn confirm_kit(&self) -> AppResult<()> {
        let mut pending = self.kit.lock().map_err(|_| AppError::Locked)?;
        let kit = pending.as_ref().ok_or(AppError::Locked)?;
        self.with(|open| {
            open.store.mark_recovery_key_displayed()?;
            let (Some(server), Some(email)) = (&kit.server, &kit.email) else {
                return Ok(());
            };
            let account = VaultStore::account_id(&self.store_path())?
                .ok_or_else(|| AppError::Failed("the vault has no account".to_owned()))?;
            let secret_key = parse_secret_key(&kit.secret_key, account, false)?;
            let credential = AccountCredential {
                secret_key: &secret_key,
                password: &kit.password,
            };
            let (server, email) =
                crate::sync::server::signup(&mut open.store, account, server, email, credential)?;
            self.save_profile(&Profile {
                email: Some(email),
                server: Some(server),
            })
        })?;
        pending.take();
        Ok(())
    }

    pub fn kit_text(&self) -> AppResult<Zeroizing<String>> {
        let kit = self.kit.lock().map_err(|_| AppError::Locked)?;
        let kit = kit.as_ref().ok_or(AppError::Locked)?;
        Ok(Zeroizing::new(format!(
            "Obsidian recovery kit\n\nAccount       {}\nServer        {}\nSecret Key    {}\nRecovery Key  {}\n\n{}\n",
            kit.email.as_deref().unwrap_or(&kit.account),
            kit.server.as_deref().unwrap_or("this device only"),
            kit.secret_key.as_str(),
            kit.recovery_key.as_str(),
            KIT_WARNING,
        )))
    }

    pub fn unlock(&self, password: &str, typed_key: Option<&str>) -> AppResult<()> {
        let path = self.store_path();
        if !path.exists() {
            return Err(AppError::NoVault);
        }
        let Some(account) = VaultStore::account_id(&path)? else {
            let store = VaultStore::unlock(&path, Unlock::Password(password.as_bytes()))?;
            self.set_open(Open::new(store));
            return Ok(());
        };
        let account_hex = hex(account.0);
        let text = match typed_key {
            Some(typed) => Zeroizing::new(typed.to_owned()),
            None => self
                .find_secret_key(&account_hex)
                .ok_or(AppError::NeedsSecretKey)?,
        };
        let secret_key = parse_secret_key(&text, account, typed_key.is_some())?;
        let store = VaultStore::unlock(
            &path,
            Unlock::Account(AccountCredential {
                secret_key: &secret_key,
                password,
            }),
        )?;
        if typed_key.is_some() {
            self.keep_secret_key(&account_hex, &secret_key.encode(account))?;
        }
        self.set_open(Open::new(store));
        Ok(())
    }
}

pub fn parse_secret_key(text: &str, account: AccountId, typed: bool) -> AppResult<SecretKey> {
    SecretKey::parse(text.trim(), account).map_err(|_| {
        if typed {
            AppError::BadSecretKey
        } else {
            AppError::NeedsSecretKey
        }
    })
}

const KIT_WARNING: &str = "This is the only time the Secret Key and the Recovery Key are shown. Keep them offline and away from this computer. The Recovery Key alone opens this vault.";

#[cfg(test)]
mod tests {
    use crate::error::AppError;
    use crate::vault::testing::{PASSWORD, Scratch};

    #[test]
    fn a_created_vault_unlocks_with_the_password_and_the_kept_secret_key() {
        let scratch = Scratch::new("create");
        let session = &scratch.session;
        assert!(!session.status().exists);
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        assert!(kit.secret_key.starts_with("S1-"));
        assert!(session.status().exists);
        assert_eq!(session.status().protection, "password-only");
        session.confirm_kit().unwrap();
        assert!(session.lock());
        assert_eq!(
            session.unlock("not the password at all", None),
            Err(AppError::WrongPassword)
        );
        session.unlock(PASSWORD, None).unwrap();
        assert!(session.is_unlocked());
    }

    #[test]
    fn a_missing_secret_key_is_asked_for_and_kept_once_typed() {
        let scratch = Scratch::new("secret-key");
        let session = &scratch.session;
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        let typed = kit.secret_key.clone();
        session.lock();
        std::fs::remove_file(session.secret_key_path()).unwrap();
        assert_eq!(
            session.unlock(PASSWORD, None),
            Err(AppError::NeedsSecretKey)
        );
        let mut wrong = typed.clone();
        wrong.replace_range(4..5, if &typed[4..5] == "A" { "B" } else { "A" });
        assert_eq!(
            session.unlock(PASSWORD, Some(&wrong)),
            Err(AppError::BadSecretKey)
        );
        session.unlock(PASSWORD, Some(&typed)).unwrap();
        session.lock();
        session.unlock(PASSWORD, None).unwrap();
    }

    #[test]
    fn weak_master_passwords_are_refused_before_anything_is_written() {
        let scratch = Scratch::new("weak");
        let session = &scratch.session;
        assert!(matches!(
            session.create_account("tulip-lamp", None, None),
            Err(AppError::Invalid(_))
        ));
        assert!(!session.store_path().exists());
    }
}
