use obsidian_account::{AccountId, SecretKey};
use obsidian_crypto::{Argon2Profile, RecoveryKey};
use obsidian_generator::MASTER_PASSWORD_POLICY;
use obsidian_keystore::{Location, SecretKeyStore};
use obsidian_vault::{AccountCredential, Protection, Unlock, VaultStore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{Keeping, Kit, Live, Open, SecretKeyProtection, Session, hex};
use crate::error::{AppError, AppResult};
use crate::platform::files;
use crate::platform::lock_watch::{self, Watchers};

#[cfg(test)]
struct NeverSeals;

#[cfg(test)]
impl obsidian_keystore::protected::Protector for NeverSeals {
    fn location(&self) -> obsidian_keystore::Location {
        obsidian_keystore::Location::Dpapi
    }

    fn seal(&self, _plaintext: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn open(&self, _sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        None
    }
}

#[cfg(test)]
struct LockableKeyring(std::path::PathBuf);

#[cfg(test)]
impl LockableKeyring {
    fn locked(&self) -> bool {
        self.0.with_extension("locked").exists()
    }
}

#[cfg(test)]
impl obsidian_keystore::Keystore for LockableKeyring {
    fn location(&self) -> Location {
        Location::SecretService
    }

    fn put(&self, secret: &str) -> bool {
        !self.locked() && std::fs::write(&self.0, secret).is_ok()
    }

    fn get(&self) -> Option<Zeroizing<String>> {
        (!self.locked())
            .then(|| std::fs::read_to_string(&self.0).ok().map(Zeroizing::new))
            .flatten()
    }

    fn delete(&self) -> bool {
        !self.locked() && std::fs::remove_file(&self.0).is_ok()
    }
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub email: Option<String>,
    pub server: Option<String>,
    pub created: Option<u64>,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub exists: bool,
    pub unlocked: bool,
    pub account: Option<String>,
    pub email: Option<String>,
    pub server: Option<String>,
    pub protection: &'static str,
    pub device_unlock: &'static str,
    pub auto_lock_minutes: u32,
    pub lock_watch: Watchers,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KitView {
    pub account: String,
    pub secret_key: String,
    pub recovery_key: String,
    pub email: Option<String>,
    pub server: Option<String>,
    pub created: Option<u64>,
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
        Ok(files::write_private(&self.profile_path(), &bytes)?)
    }

    pub fn status(&self) -> Status {
        let profile = self.profile();
        Status {
            exists: self.store_path().exists(),
            unlocked: self.is_unlocked(),
            account: self
                .is_unlocked()
                .then(|| self.account().ok().map(|account| hex(account.0)))
                .flatten(),
            email: profile.email,
            server: profile.server,
            protection: self.protection_label(),
            #[cfg(target_os = "linux")]
            device_unlock: self.device_unlock(),
            #[cfg(not(target_os = "linux"))]
            device_unlock: "unsupported",
            auto_lock_minutes: super::settings::load(&self.dir).auto_lock_minutes,
            lock_watch: lock_watch::watchers(),
        }
    }

    fn protection_label(&self) -> &'static str {
        let protection = *self
            .secret_key_protection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match protection {
            SecretKeyProtection::Unknown => self.secret_keys().location().id(),
            SecretKeyProtection::Stored(location) => location.id(),
            SecretKeyProtection::NotStored => "none",
        }
    }

    pub(crate) fn secret_keys(&self) -> SecretKeyStore {
        match self.keeping {
            Keeping::Platform => SecretKeyStore::platform(&self.dir, true),
            Keeping::None => SecretKeyStore::platform(&self.dir, false),
            #[cfg(all(test, target_os = "linux"))]
            Keeping::Memory => SecretKeyStore::platform(&self.dir, false),
            #[cfg(test)]
            Keeping::Unusable => SecretKeyStore::new(
                self.dir.join("secret-key"),
                Some(Box::new(obsidian_keystore::protected::Protected::new(
                    self.dir.join("secret-key-protected"),
                    Box::new(NeverSeals),
                ))),
            ),
            #[cfg(test)]
            Keeping::Lockable => SecretKeyStore::new(
                self.dir.join("secret-key"),
                Some(Box::new(LockableKeyring(self.dir.join("keyring")))),
            ),
        }
    }

    pub fn keep_secret_key(&self, encoded: &str) -> AppResult<()> {
        let kept = self.secret_keys().save_with_location(encoded);
        self.set_secret_key_location(kept.as_ref().ok().copied());
        Ok(kept.map(|_| ())?)
    }

    fn set_secret_key_location(&self, location: Option<Location>) {
        *self
            .secret_key_protection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            location.map_or(SecretKeyProtection::NotStored, SecretKeyProtection::Stored);
    }

    fn forget_secret_key(&self) -> std::io::Result<()> {
        self.secret_keys().forget()?;
        self.set_secret_key_location(None);
        Ok(())
    }

    pub fn forget_device(&self) -> AppResult<()> {
        #[cfg(target_os = "linux")]
        self.forget_device_key()?;
        let forgotten = self.forget_secret_key();
        self.remove_vault_files();
        Ok(forgotten?)
    }

    fn remove_vault_files(&self) {
        let _ = std::fs::remove_file(self.store_path());
        let _ = std::fs::remove_file(self.profile_path());
        let _ = std::fs::remove_file(self.dir.join(crate::sync::deletion::PENDING_DELETION_FILE));
    }

    pub fn create_account(
        &self,
        password: &str,
        server: Option<&str>,
        email: Option<&str>,
    ) -> AppResult<KitView> {
        let opening = self.opening();
        let _operation = self.account_operation();
        opening.check()?;
        if self.store_path().exists() {
            return Err(AppError::Invalid(
                "a vault already exists on this device".to_owned(),
            ));
        }
        if email.is_some() && server.is_none() {
            return Err(AppError::Invalid(
                "a contact email needs a server address".to_owned(),
            ));
        }
        MASTER_PASSWORD_POLICY
            .check(password, &[])
            .map_err(|violation| AppError::Invalid(violation.to_string()))?;
        files::private_dir(&self.dir)?;
        let secret_key =
            SecretKey::generate().map_err(|_| AppError::Failed("no randomness".to_owned()))?;
        let created = self.create_store(opening, password, &secret_key, server, email);
        if created.is_err() && matches!(VaultStore::account_id(&self.store_path()), Ok(Some(_))) {
            let _ = self.forget_device();
        }
        created
    }

    fn create_store(
        &self,
        opening: Live<'_>,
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
        let pending =
            RecoveryKey::generate().map_err(|_| AppError::Failed("no randomness".to_owned()))?;
        store.install_pending_recovery_key(&pending)?;
        let recovery_key = pending.encode();
        let account_hex = hex(account.0);
        self.keep_secret_key(&encoded)?;
        let created = super::unix_now();
        self.save_profile(&Profile {
            email: None,
            server: None,
            created: Some(created),
        })?;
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
            created: Some(created),
        };
        opening.finish_open(Open::new(store)?)?;
        let mut pending = self.kit.lock().map_err(|_| AppError::Locked)?;
        opening.check()?;
        *pending = Some(kit);
        Ok(view)
    }

    pub fn confirm_kit(&self, local: bool) -> AppResult<()> {
        let _operation = self.account_operation();
        let (server, email, password, secret_key) = {
            let pending = self.kit.lock().map_err(|_| AppError::Locked)?;
            let kit = pending.as_ref().ok_or(AppError::Locked)?;
            (
                kit.server.clone(),
                kit.email.clone(),
                kit.password.clone(),
                kit.secret_key.clone(),
            )
        };
        self.with(|open| {
            if !open.store.recovery_key_displayed() {
                open.store.confirm_recovery_key()?;
            }
            let (Some(server), false) = (&server, local) else {
                return Ok(());
            };
            let secret_key = parse_secret_key(&secret_key, self.account()?, false)?;
            self.link(
                open,
                server,
                email.as_deref(),
                false,
                &password,
                &secret_key,
            )
        })?;
        self.kit.lock().map_err(|_| AppError::Locked)?.take();
        Ok(())
    }

    pub fn discard_account(&self) -> AppResult<()> {
        let _operation = self.account_operation();
        if self.kit.lock().map_err(|_| AppError::Locked)?.is_none() {
            return Err(AppError::Invalid(
                "only an account whose kit is not confirmed can be discarded".to_owned(),
            ));
        }
        self.account()?;
        self.forget_secret_key()?;
        self.lock_and_close();
        self.remove_vault_files();
        Ok(())
    }

    pub fn connect_server(
        &self,
        server: &str,
        email: Option<&str>,
        all_devices_updated: bool,
        password: &str,
    ) -> AppResult<()> {
        let _operation = self.account_operation();
        if self.profile().server.is_some() {
            return Err(AppError::Invalid(
                "this vault is already connected to a server".to_owned(),
            ));
        }
        let account = self.account()?;
        let (text, _) = self.secret_keys().load().ok_or(AppError::NeedsSecretKey)?;
        let secret_key = parse_secret_key(&text, account, false)?;
        self.with(|open| {
            if !open.store.recovery_key_displayed() {
                return Err(AppError::Invalid(
                    "confirm your recovery kit before you connect to a server".to_owned(),
                ));
            }
            self.link(
                open,
                server,
                email,
                all_devices_updated,
                password,
                &secret_key,
            )
        })
    }

    pub fn sign_out(&self) -> AppResult<()> {
        let _operation = self.account_operation();
        if self.profile().server.is_none() {
            return Err(AppError::Invalid(
                "this vault is kept on this device only, so signing out would delete it".to_owned(),
            ));
        }
        self.account()?;
        self.lock_and_close();
        #[cfg(target_os = "linux")]
        self.forget_device_key()
            .map_err(|_| AppError::SignOutUnfinished)?;
        self.forget_secret_key()
            .map_err(|_| AppError::SignOutUnfinished)?;
        self.remove_vault_files();
        Ok(())
    }

    pub(super) fn account(&self) -> AppResult<AccountId> {
        VaultStore::account_id(&self.store_path())?
            .ok_or_else(|| AppError::Failed("the vault has no account".to_owned()))
    }

    fn link(
        &self,
        open: &mut Open,
        server: &str,
        email: Option<&str>,
        all_devices_updated: bool,
        password: &str,
        secret_key: &SecretKey,
    ) -> AppResult<()> {
        let credential = AccountCredential {
            secret_key,
            password,
        };
        let live = self.live(open);
        let (server, email) = crate::sync::server::signup(
            &mut open.store,
            live,
            self.account()?,
            server,
            email,
            all_devices_updated,
            credential,
        )?;
        self.save_profile(&Profile {
            email,
            server: Some(server),
            created: self.profile().created,
        })
    }

    pub fn pending_kit(&self) -> AppResult<Option<KitView>> {
        let created = self.profile().created;
        let kit = self.kit.lock().map_err(|_| AppError::Locked)?;
        Ok(kit.as_ref().map(|kit| KitView {
            account: kit.account.clone(),
            secret_key: kit.secret_key.to_string(),
            recovery_key: kit.recovery_key.to_string(),
            email: kit.email.clone(),
            server: kit.server.clone(),
            created,
        }))
    }

    fn resume_kit(&self, opening: Live<'_>, account: AccountId, password: &str, secret_key: &str) {
        let waiting = self
            .with(|open| {
                if open.store.recovery_key_displayed() {
                    return Ok(None);
                }
                Ok(open.store.pending_recovery_key().ok().flatten())
            })
            .ok()
            .flatten();
        let Some(recovery_key) = waiting else {
            return;
        };
        if let Ok(mut kit) = self.kit.lock()
            && opening.holds()
        {
            *kit = Some(Kit {
                account: hex(account.0),
                password: Zeroizing::new(password.to_owned()),
                secret_key: Zeroizing::new(secret_key.to_owned()),
                recovery_key: Zeroizing::new(recovery_key.encode().to_string()),
                email: None,
                server: None,
            });
        }
    }

    pub fn kit_text(&self) -> AppResult<Zeroizing<String>> {
        let kit = self.kit.lock().map_err(|_| AppError::Locked)?;
        let kit = kit.as_ref().ok_or(AppError::Locked)?;
        let contact = kit
            .email
            .as_deref()
            .map(|email| format!("Contact email  {email}\n"))
            .unwrap_or_default();
        Ok(Zeroizing::new(format!(
            "Obsidian recovery kit\n\nAccount ID     {}\nServer         {}\n{contact}Secret Key     {}\nRecovery Key   {}\n\n{}\n",
            kit.account,
            kit.server.as_deref().unwrap_or("this device only"),
            kit.secret_key.as_str(),
            kit.recovery_key.as_str(),
            KIT_WARNING,
        )))
    }

    pub fn unlock(&self, password: &str, typed_key: Option<&str>) -> AppResult<()> {
        let opening = self.opening();
        let _operation = self.account_operation();
        opening.check()?;
        let path = self.store_path();
        if !path.exists() {
            return Err(AppError::NoVault);
        }
        files::private_dir(&self.dir)?;
        let Some(account) = VaultStore::account_id(&path)? else {
            let store = VaultStore::unlock(&path, Unlock::Password(password.as_bytes()))?;
            return opening.finish_open(Open::new(store)?);
        };
        let (text, location) = match typed_key {
            Some(typed) => (Zeroizing::new(typed.to_owned()), None),
            None => {
                let (text, location) = self.secret_keys().load().ok_or(AppError::NeedsSecretKey)?;
                (text, Some(location))
            }
        };
        let secret_key = parse_secret_key(&text, account, typed_key.is_some())?;
        let store = VaultStore::unlock(
            &path,
            Unlock::Account(AccountCredential {
                secret_key: &secret_key,
                password,
            }),
        )?;
        let encoded = secret_key.encode(account);
        if let Some(location) = location {
            self.set_secret_key_location(Some(location));
        } else if opening.holds() {
            let kept = self.secret_keys().reseal(&encoded);
            self.set_secret_key_location(kept.ok());
        }
        opening.finish_open(Open::new(store)?)?;
        self.resume_kit(opening, account, password, &encoded);
        opening.check()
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
    use std::sync::atomic::Ordering;

    use super::Profile;
    use crate::error::AppError;
    use crate::vault::testing::{PASSWORD, Scratch, free_port, idle_for_minutes};

    #[cfg(windows)]
    #[test]
    fn windows_seals_the_secret_key_and_opens_the_vault_again_without_it_being_typed() {
        use crate::vault::{Keeping, Session};

        let scratch = Scratch::new("sealed");
        let session = Session::new(scratch.session.dir.clone(), Keeping::Platform);
        let sealed = session.dir.join("secret-key-protected");
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        obsidian_keystore::assert_current_user_dir_dacl(&session.dir);
        let typed = kit.secret_key.as_str();
        session.confirm_kit(false).unwrap();
        assert_eq!(session.status().protection, "dpapi");
        assert!(sealed.exists());
        assert!(!session.dir.join("secret-key").exists());
        assert!(
            !std::fs::read(&sealed)
                .unwrap()
                .windows(typed.len())
                .any(|at| at == typed.as_bytes())
        );

        assert!(session.lock());
        let session = Session::new(session.dir.clone(), Keeping::Platform);
        let legacy = session.dir.join("secret-key");
        std::fs::create_dir(&legacy).unwrap();
        assert_eq!(session.status().protection, "file");
        assert_eq!(
            session.unlock("incorrect password", None),
            Err(AppError::WrongPassword)
        );
        assert_eq!(session.status().protection, "file");
        session.unlock(PASSWORD, None).unwrap();
        assert!(session.is_unlocked());
        assert!(legacy.is_dir());
        assert_eq!(session.status().protection, "dpapi");

        assert!(session.lock());
        assert_eq!(session.status().protection, "dpapi");
        std::fs::remove_dir(&legacy).unwrap();
        let mut damaged = std::fs::read(&sealed).unwrap();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        std::fs::write(&sealed, &damaged).unwrap();
        assert_eq!(
            session.unlock(PASSWORD, None),
            Err(AppError::NeedsSecretKey)
        );
        assert_eq!(session.status().protection, "dpapi");
        session.unlock(PASSWORD, Some(typed)).unwrap();
        assert!(session.is_unlocked());
        assert_eq!(session.status().protection, "dpapi");

        session.forget_device().unwrap();
        assert_eq!(session.status().protection, "none");
        assert!(!sealed.exists());
        assert!(!session.dir.join("secret-key").exists());
    }

    #[test]
    fn protection_recovers_after_unlock_with_a_kept_key_following_a_failed_save() {
        let scratch = Scratch::new("cannot-seal");
        let kit = scratch
            .session
            .create_account(PASSWORD, None, None)
            .unwrap();
        scratch.session.confirm_kit(false).unwrap();
        let legacy = scratch.session.secret_key_path();
        let kept = scratch.session.dir.join("kept");
        std::fs::rename(&legacy, &kept).unwrap();

        let session = scratch.keystore_that_cannot_seal();
        assert_eq!(
            session.unlock(PASSWORD, None),
            Err(AppError::NeedsSecretKey)
        );
        session.unlock(PASSWORD, Some(&kit.secret_key)).unwrap();
        assert!(session.is_unlocked());
        assert_eq!(session.status().protection, "none");
        assert!(!legacy.exists());
        assert!(!session.dir.join("secret-key-protected").exists());
        assert!(session.create_account(PASSWORD, None, None).is_err());

        assert!(session.lock());
        std::fs::rename(kept, legacy).unwrap();
        assert_eq!(
            session.unlock("incorrect password", None),
            Err(AppError::WrongPassword)
        );
        assert_eq!(session.status().protection, "none");
        session.unlock(PASSWORD, None).unwrap();
        assert_eq!(session.status().protection, "file");
    }

    #[test]
    fn recovery_while_the_keyring_is_locked_never_writes_a_secret_key_file() {
        use crate::vault::{Keeping, Session};

        let scratch = Scratch::new("locked-keyring");
        let session = Session::new(scratch.session.dir.clone(), Keeping::Lockable);
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        assert_eq!(session.status().protection, "secret-service");
        let file = session.secret_key_path();
        let locked = session.dir.join("keyring.locked");
        assert!(session.lock());
        std::fs::write(&locked, "").unwrap();

        let session = Session::new(session.dir.clone(), Keeping::Lockable);
        assert_eq!(
            session.unlock(PASSWORD, None),
            Err(AppError::NeedsSecretKey)
        );
        assert_eq!(
            session.unlock("incorrect password", Some(&kit.secret_key)),
            Err(AppError::WrongPassword)
        );
        assert_eq!(session.status().protection, "secret-service");
        session.unlock(PASSWORD, Some(&kit.secret_key)).unwrap();
        assert!(session.is_unlocked());
        assert!(!file.exists());
        assert_eq!(session.status().protection, "none");

        assert!(session.lock());
        let session = Session::new(session.dir.clone(), Keeping::Lockable);
        assert_eq!(session.status().protection, "secret-service");
        assert_eq!(
            session.unlock(PASSWORD, None),
            Err(AppError::NeedsSecretKey)
        );
        assert!(!file.exists());

        std::fs::remove_file(&locked).unwrap();
        session.unlock(PASSWORD, None).unwrap();
        assert_eq!(session.status().protection, "secret-service");
        assert!(!file.exists());
    }

    #[test]
    fn recovery_keeps_an_existing_file_store_when_the_keyring_is_locked() {
        use crate::vault::{Keeping, Session};

        let scratch = Scratch::new("locked-keyring-file");
        let session = Session::new(scratch.session.dir.clone(), Keeping::Lockable);
        let locked = session.dir.join("keyring.locked");
        std::fs::create_dir_all(&session.dir).unwrap();
        std::fs::write(&locked, "").unwrap();
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        assert_eq!(session.status().protection, "file");
        let file = session.secret_key_path();
        assert!(session.lock());
        std::fs::write(&file, "damaged\n").unwrap();

        let session = Session::new(session.dir.clone(), Keeping::Lockable);
        assert_eq!(
            session.unlock(PASSWORD, None),
            Err(AppError::NeedsSecretKey)
        );
        session.unlock(PASSWORD, Some(&kit.secret_key)).unwrap();
        assert_eq!(session.status().protection, "file");
        assert!(session.lock());
        session.unlock(PASSWORD, None).unwrap();

        assert!(session.lock());
        std::fs::remove_file(&locked).unwrap();
        session.unlock(PASSWORD, None).unwrap();
        assert_eq!(session.status().protection, "secret-service");
        assert!(!file.exists());
    }

    #[test]
    fn a_created_vault_unlocks_with_the_password_and_the_kept_secret_key() {
        let scratch = Scratch::new("create");
        let session = &scratch.session;
        assert!(!session.status().exists);
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        assert!(kit.secret_key.starts_with("S1-"));
        assert!(session.status().exists);
        assert_eq!(session.status().protection, "file");
        session.confirm_kit(false).unwrap();
        assert!(session.lock());
        assert_eq!(
            session.unlock("not the password at all", None),
            Err(AppError::WrongPassword)
        );
        session.unlock(PASSWORD, None).unwrap();
        assert!(session.is_unlocked());
    }

    #[test]
    fn the_idle_lock_applies_while_the_recovery_kit_is_unconfirmed() {
        let scratch = Scratch::new("idle-kit");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.auto_lock_minutes.store(1, Ordering::Relaxed);
        idle_for_minutes(session, 2);
        assert!(session.idle_expired());
    }

    #[test]
    fn an_unconfirmed_recovery_kit_comes_back_with_the_same_keys_after_an_unlock() {
        let scratch = Scratch::new("resume-kit");
        let session = &scratch.session;
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        let (secret_key, recovery_key) = (kit.secret_key.clone(), kit.recovery_key.clone());
        let created = kit.created;
        assert!(created.is_some());
        drop(kit);
        assert!(session.lock());
        assert_eq!(session.kit_text().err(), Some(AppError::Locked));
        session.unlock(PASSWORD, None).unwrap();
        let resumed = session.pending_kit().unwrap().unwrap();
        assert_eq!(resumed.secret_key, secret_key);
        assert_eq!(resumed.recovery_key, recovery_key);
        assert_eq!(resumed.created, created);
        let text = session.kit_text().unwrap();
        assert!(text.contains(recovery_key.as_str()));
        session.confirm_kit(false).unwrap();
        assert!(session.pending_kit().unwrap().is_none());
        session.lock();
        session.unlock(PASSWORD, None).unwrap();
        assert!(session.pending_kit().unwrap().is_none());
    }

    #[test]
    fn a_vault_whose_kit_was_never_confirmed_can_connect_after_an_unlock() {
        let scratch = Scratch::new("resume-connect");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        let port = free_port();
        let server = format!("http://127.0.0.1:{port}");
        assert_eq!(
            session.connect_server(&server, None, false, PASSWORD).err(),
            Some(AppError::Invalid(
                "confirm your recovery kit before you connect to a server".to_owned()
            ))
        );
        session.lock();
        session.unlock(PASSWORD, None).unwrap();
        session.confirm_kit(false).unwrap();
        let refused = session.connect_server(&server, None, false, PASSWORD).err();
        assert!(
            matches!(refused, Some(AppError::Unreachable(_))),
            "{refused:?}"
        );
    }

    #[test]
    fn connecting_to_an_older_server_asks_to_update_it_and_links_nothing() {
        use std::io::{Read, Write};

        let scratch = Scratch::new("connect-older");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let _ = stream.read(&mut [0; 4096]);
                let body = b"\xa1\x65error\x69not-found";
                let _ = write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\ncontent-type: application/cbor\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(body);
            }
        });
        assert_eq!(
            session.connect_server(&server, None, false, PASSWORD),
            Err(AppError::Invalid(
                "the server runs an older version of Obsidian; update the server, then try again"
                    .to_owned()
            ))
        );
        assert_eq!(session.check_local_restore(), Ok(()));
    }

    #[test]
    fn locking_does_not_wait_for_a_connect_that_never_answers() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let scratch = Scratch::new("connect-stall");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = format!("http://{}", listener.local_addr().unwrap());
        let (reached, arrived) = mpsc::channel();
        std::thread::scope(|scope| {
            let accepting = scope.spawn(move || {
                let held = listener.accept().unwrap().0;
                reached.send(()).unwrap();
                held
            });
            let connecting = scope.spawn(|| session.connect_server(&server, None, false, PASSWORD));
            arrived.recv().unwrap();
            let started = Instant::now();
            let locked = session.lock();
            let waited = started.elapsed();
            assert!(locked);
            assert!(waited < Duration::from_secs(1), "lock waited {waited:?}");
            assert!(!session.is_unlocked());
            drop(accepting.join().unwrap());
            assert!(connecting.join().unwrap().is_err());
        });
        assert!(!session.is_unlocked());
    }

    #[test]
    fn an_unconfirmed_account_is_discarded_after_an_unlock() {
        let scratch = Scratch::new("resume-discard");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.lock();
        session.unlock(PASSWORD, None).unwrap();
        session.discard_account().unwrap();
        assert!(!session.status().exists);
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

    #[test]
    fn going_back_from_an_unconfirmed_kit_removes_the_new_vault() {
        let scratch = Scratch::new("discard");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.discard_account().unwrap();
        assert!(!session.status().exists);
        assert!(!session.secret_key_path().exists());
        assert!(!session.is_unlocked());
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        assert!(matches!(
            session.discard_account(),
            Err(AppError::Invalid(_))
        ));
        assert!(session.status().exists);
    }

    #[test]
    fn discarding_an_account_reports_a_secret_key_that_could_not_be_removed() {
        let scratch = Scratch::new("discard-stuck-key");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        std::fs::remove_file(session.secret_key_path()).unwrap();
        std::fs::create_dir(session.secret_key_path()).unwrap();
        assert!(session.discard_account().is_err());
    }

    #[test]
    fn a_secret_key_that_could_not_be_removed_keeps_the_vault_so_sign_out_can_be_retried() {
        let scratch = Scratch::new("sign-out-retry");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        let profile = Profile {
            email: Some("mara.demo@example.com".to_owned()),
            server: Some("https://sync.example.com".to_owned()),
            created: None,
        };
        session.save_profile(&profile).unwrap();
        let kept = session.dir.join("kept");
        std::fs::rename(session.secret_key_path(), &kept).unwrap();
        std::fs::create_dir(session.secret_key_path()).unwrap();
        assert_eq!(session.sign_out(), Err(AppError::SignOutUnfinished));
        assert!(!session.is_unlocked());
        assert!(session.status().exists);
        assert_eq!(session.status().protection, "file");
        assert_eq!(session.profile(), profile);
        std::fs::remove_dir(session.secret_key_path()).unwrap();
        std::fs::rename(kept, session.secret_key_path()).unwrap();
        session.sign_out().unwrap();
        assert!(!session.status().exists);
        assert_eq!(session.status().protection, "none");
        assert_eq!(session.profile(), Profile::default());
        assert!(!session.secret_key_path().exists());
    }

    #[test]
    fn sign_out_removes_the_key_after_an_in_progress_account_write() {
        use std::sync::mpsc::{self, RecvTimeoutError};
        use std::time::Duration;

        use crate::vault::{Keeping, Session};

        let scratch = Scratch::new("sign-out-key-write");
        let session = &Session::new(scratch.session.dir.clone(), Keeping::Lockable);
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        session
            .save_profile(&Profile {
                server: Some("https://sync.example.com".to_owned()),
                ..Profile::default()
            })
            .unwrap();

        std::thread::scope(|scope| {
            let operation = session.account_operation();
            let (started, ready) = mpsc::channel();
            let (finished, result) = mpsc::channel();
            scope.spawn(move || {
                started.send(()).unwrap();
                finished.send(session.sign_out()).unwrap();
            });
            ready.recv().unwrap();
            assert_eq!(
                result.recv_timeout(Duration::from_millis(200)),
                Err(RecvTimeoutError::Timeout)
            );
            assert!(session.lock());
            session.keep_secret_key(&kit.secret_key).unwrap();
            drop(operation);
            result.recv().unwrap().unwrap();
        });

        assert!(!session.is_unlocked());
        assert!(!session.store_path().exists());
        assert!(!session.secret_key_path().exists());
        assert!(!session.dir.join("keyring").exists());
    }

    #[test]
    fn discard_preserves_the_pending_kit_when_keyring_removal_fails() {
        use crate::vault::{Keeping, Session};

        let scratch = Scratch::new("discard-locked-keyring");
        let session = Session::new(scratch.session.dir.clone(), Keeping::Lockable);
        session.create_account(PASSWORD, None, None).unwrap();
        let locked_keyring = session.dir.join("keyring.locked");
        std::fs::write(&locked_keyring, "").unwrap();

        assert!(session.discard_account().is_err());
        assert!(session.store_path().exists());
        assert!(session.pending_kit().unwrap().is_some());
        assert!(session.dir.join("keyring").exists());

        std::fs::remove_file(locked_keyring).unwrap();
        session.discard_account().unwrap();
        assert!(!session.store_path().exists());
        assert!(!session.dir.join("keyring").exists());
        assert!(!session.is_unlocked());
    }

    #[test]
    fn a_failed_registration_can_continue_on_this_device() {
        let scratch = Scratch::new("unregistered");
        let session = &scratch.session;
        let port = free_port();
        let server = format!("http://127.0.0.1:{port}");
        session
            .create_account(PASSWORD, Some(&server), Some("mara.demo@example.com"))
            .unwrap();
        assert!(session.confirm_kit(false).is_err());
        assert!(session.kit_text().is_ok());
        session.confirm_kit(true).unwrap();
        assert!(session.kit_text().is_err());
        let status = session.status();
        assert_eq!((status.server, status.email), (None, None));
        assert!(session.is_unlocked());
    }

    #[test]
    fn the_account_id_is_shown_only_while_the_vault_is_unlocked() {
        let scratch = Scratch::new("locked-account-id");
        let session = &scratch.session;
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        assert_eq!(
            session.status().account.as_deref(),
            Some(kit.account.as_str())
        );
        session.lock();
        assert!(session.status().exists);
        assert_eq!(session.status().account, None);
        session.unlock(PASSWORD, None).unwrap();
        assert_eq!(
            session.status().account.as_deref(),
            Some(kit.account.as_str())
        );
    }

    #[test]
    fn a_server_account_needs_no_email_and_an_email_needs_a_server() {
        let scratch = Scratch::new("email-optional");
        let session = &scratch.session;
        assert!(matches!(
            session.create_account(PASSWORD, None, Some("mara.demo@example.com")),
            Err(AppError::Invalid(_))
        ));
        let kit = session
            .create_account(PASSWORD, Some("https://vault.example.org"), None)
            .unwrap();
        assert_eq!(kit.email, None);
        assert_eq!(
            session.status().account.as_deref(),
            Some(kit.account.as_str())
        );
        let text = session.kit_text().unwrap();
        let text = text.as_str();
        assert!(
            text.contains(&format!("Account ID     {}", kit.account)),
            "{text}"
        );
        assert!(!text.contains("Contact email"), "{text}");
    }

    #[test]
    fn a_vault_on_this_device_only_cannot_be_signed_out() {
        let scratch = Scratch::new("local-sign-out");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        assert!(matches!(session.sign_out(), Err(AppError::Invalid(_))));
        assert!(session.is_unlocked());
        assert!(session.status().exists);
        assert_eq!(session.unsynced_changes(), Ok(None));
    }
}
