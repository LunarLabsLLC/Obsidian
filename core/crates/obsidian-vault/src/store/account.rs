use std::collections::{BTreeMap, BTreeSet};

use obsidian_crypto::{
    KEY_LEN, NONCE_LEN, Nonce, PUBLIC_KEY_LEN, Purpose, SEALING_PUBLIC_KEY_LEN, SealingKey,
    SealingPublicKey, SigningKey, SubKey, Suite, SymmetricKey, VerifyingKey,
};
use obsidian_keys::IdentityKeys;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;

use crate::cbor::{SecretBytes, decode_canonical, encode, encode_secret};
use crate::registry::{Hash, LOCAL_SERVER, Registry, SealedKeyring, known_suite, server_url};
use crate::{AccountId, DeviceId, ID_LEN, StoreId, VaultError, VaultId, WrapContext};

const MAX_STATE_LEN: usize = 64 * 1024;
const MAX_KEYRING_LEN: usize = 2048;
const STATE_VERSION: u64 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountState {
    pub(crate) account: AccountId,
    pub(crate) generation: u64,
    pub(crate) epoch: u64,
    pub(crate) registry: (u64, Hash),
    pub(crate) suite_floor: u64,
    pub(crate) vaults: BTreeMap<VaultId, (u64, Hash)>,
    pub(crate) slots: BTreeMap<String, Hash>,
    pub(crate) stale: BTreeSet<DeviceId>,
    pub(crate) password_reentry: bool,
    pub(crate) restored: BTreeMap<VaultId, VaultId>,
    pub(crate) server: String,
    pub(crate) receipt_key: Option<VerifyingKey>,
}

impl AccountState {
    pub(crate) fn pin_registry(&mut self, registry: &Registry) {
        self.registry = registry.head();
        self.suite_floor = self.suite_floor.max(registry.suite_floor());
    }

    pub(crate) fn adopt_server(&mut self, registry: &Registry) {
        self.server = registry.server().to_owned();
        self.receipt_key = registry.receipt_key();
    }

    pub(crate) fn seal(
        &self,
        user_key: &SymmetricKey,
        store: StoreId,
    ) -> Result<Vec<u8>, VaultError> {
        self.server_consistent()?;
        let nonce = Nonce::generate()?;
        let ciphertext = obsidian_crypto::encrypt(
            &user_key.derive(Purpose::KeyWrap),
            &nonce,
            &self.aad(store),
            &self.contents(),
        )?;
        let bytes = encode(&WireState {
            v: STATE_VERSION,
            ct: ByteBuf::from(ciphertext),
            nonce: ByteArray::new(*nonce.as_bytes()),
            account: ByteArray::new(self.account.0),
            generation: self.generation,
        });
        if bytes.len() > MAX_STATE_LEN {
            return Err(VaultError::TooLarge);
        }
        Ok(bytes)
    }

    pub(crate) fn open(
        user_key: &SymmetricKey,
        store: StoreId,
        bytes: &[u8],
    ) -> Result<Self, VaultError> {
        let wire: WireState = decode_canonical(bytes, MAX_STATE_LEN)?;
        if wire.v != STATE_VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        let mut state = Self {
            account: AccountId(wire.account.into_array()),
            generation: wire.generation,
            epoch: 0,
            registry: (0, [0; KEY_LEN]),
            suite_floor: Suite::Two.id(),
            vaults: BTreeMap::new(),
            slots: BTreeMap::new(),
            stale: BTreeSet::new(),
            password_reentry: false,
            restored: BTreeMap::new(),
            server: LOCAL_SERVER.to_owned(),
            receipt_key: None,
        };
        let plaintext = obsidian_crypto::decrypt(
            &user_key.derive(Purpose::KeyWrap),
            &Nonce::from_bytes(wire.nonce.into_array()),
            &state.aad(store),
            &wire.ct,
        )?;
        let contents: WireContents = decode_canonical(plaintext.as_bytes(), MAX_STATE_LEN)?;
        state.receipt_key = contents
            .receipt_key
            .map(|key| VerifyingKey::from_bytes(&key.into_array()))
            .transpose()?;
        state.server = contents.server;
        state.server_consistent()?;
        state.epoch = contents.epoch;
        state.registry = (contents.registry.seq, contents.registry.hash.into_array());
        if !known_suite(contents.suite_floor) {
            return Err(VaultError::UnsupportedSuite);
        }
        state.suite_floor = contents.suite_floor;
        state.vaults = contents
            .vaults
            .iter()
            .map(|pin| {
                (
                    VaultId(pin.vault.into_array()),
                    (pin.seq, pin.hash.into_array()),
                )
            })
            .collect();
        state.slots = contents
            .slots
            .iter()
            .map(|slot| (slot.name.clone(), slot.digest.into_array()))
            .collect();
        state.stale = contents
            .stale
            .iter()
            .map(|device| DeviceId(device.into_array()))
            .collect();
        state.password_reentry = contents.password_reentry;
        state.restored = contents
            .restored
            .iter()
            .map(|pair| {
                (
                    VaultId(pair.backup.into_array()),
                    VaultId(pair.target.into_array()),
                )
            })
            .collect();
        if state.contents() != plaintext.as_bytes() {
            return Err(VaultError::NonCanonical);
        }
        Ok(state)
    }

    fn aad(&self, store: StoreId) -> Vec<u8> {
        WrapContext::AccountState {
            store,
            account: self.account,
            generation: self.generation,
        }
        .aad()
    }

    fn contents(&self) -> Vec<u8> {
        encode(&WireContents {
            epoch: self.epoch,
            slots: self
                .slots
                .iter()
                .map(|(name, digest)| WireSlot {
                    name: name.clone(),
                    digest: ByteArray::new(*digest),
                })
                .collect(),
            server: self.server.clone(),
            receipt_key: self.receipt_key.map(|key| ByteArray::new(key.to_bytes())),
            suite_floor: self.suite_floor,
            vaults: self
                .vaults
                .iter()
                .map(|(vault, (seq, hash))| WirePin {
                    seq: *seq,
                    hash: ByteArray::new(*hash),
                    vault: ByteArray::new(vault.0),
                })
                .collect(),
            stale: self
                .stale
                .iter()
                .map(|device| ByteArray::new(device.0))
                .collect(),
            registry: WireRegistryPin {
                seq: self.registry.0,
                hash: ByteArray::new(self.registry.1),
            },
            password_reentry: self.password_reentry,
            restored: self
                .restored
                .iter()
                .map(|(backup, target)| WireRestored {
                    backup: ByteArray::new(backup.0),
                    target: ByteArray::new(target.0),
                })
                .collect(),
        })
    }

    fn server_consistent(&self) -> Result<(), VaultError> {
        match (self.server.as_str(), self.receipt_key) {
            (LOCAL_SERVER, None) => Ok(()),
            (url, Some(_)) => server_url(url),
            _ => Err(VaultError::InvalidField),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoveryPublic {
    pub(crate) seal: SealingPublicKey,
    pub(crate) sign: VerifyingKey,
}

pub(crate) struct Keyring {
    uek: Zeroizing<[u8; KEY_LEN]>,
    ask: Zeroizing<[u8; KEY_LEN]>,
    pub(crate) recovery: Option<RecoveryPublic>,
    backup_auth: Option<Zeroizing<[u8; KEY_LEN]>>,
    restored_vault: Option<Zeroizing<[u8; KEY_LEN]>>,
}

impl Keyring {
    pub(crate) fn generate(
        recovery: Option<(RecoveryPublic, Zeroizing<[u8; KEY_LEN]>)>,
    ) -> Result<Self, VaultError> {
        let (recovery, backup_auth) = match recovery {
            Some((recovery, backup_auth)) => (Some(recovery), Some(backup_auth)),
            None => (None, None),
        };
        Ok(Self {
            uek: Zeroizing::new(obsidian_crypto::random_bytes()?),
            ask: Zeroizing::new(obsidian_crypto::random_bytes()?),
            recovery,
            backup_auth,
            restored_vault: None,
        })
    }

    pub(crate) fn public_keys(&self) -> Result<(SealingPublicKey, VerifyingKey), VaultError> {
        let uek = SealingKey::from_seed(&SymmetricKey::from_bytes(*self.uek))?.public_key();
        let ask = SigningKey::from_seed(SymmetricKey::from_bytes(*self.ask)).verifying_key();
        Ok((uek, ask))
    }

    pub(crate) fn identity_keys(&self) -> Result<IdentityKeys, VaultError> {
        Ok(IdentityKeys::from_seeds(
            &SymmetricKey::from_bytes(*self.uek),
            SymmetricKey::from_bytes(*self.ask),
        )?)
    }

    pub(crate) fn backup_auth(&self) -> Option<Zeroizing<[u8; KEY_LEN]>> {
        self.backup_auth.clone()
    }

    pub(crate) fn restored_vault_key(&self, user_key: &SymmetricKey) -> Result<SubKey, VaultError> {
        match &self.restored_vault {
            Some(key) => Ok(SubKey::from_mac_bytes(Purpose::RestoredVault, key)?),
            None => Ok(user_key.derive(Purpose::RestoredVault)),
        }
    }

    pub(crate) fn holds_restored_vault_key(&self) -> bool {
        self.restored_vault.is_some()
    }

    pub(crate) fn keeping_restored_vault_key(mut self, key: &SubKey) -> Result<Self, VaultError> {
        self.restored_vault = Some(key.mac_bytes()?);
        Ok(self)
    }

    pub(crate) fn with_recovery(
        &self,
        recovery: Option<RecoveryPublic>,
        backup_auth: Option<Zeroizing<[u8; KEY_LEN]>>,
    ) -> Result<Self, VaultError> {
        if recovery.is_some() != backup_auth.is_some() {
            return Err(VaultError::InvalidField);
        }
        Ok(Self {
            uek: self.uek.clone(),
            ask: self.ask.clone(),
            recovery,
            backup_auth,
            restored_vault: self.restored_vault.clone(),
        })
    }

    pub(crate) fn for_emergency_retention(&self) -> Result<Self, VaultError> {
        let mut kept = self.with_recovery(None, None)?;
        kept.restored_vault = None;
        Ok(kept)
    }

    pub(crate) fn seal(
        &self,
        user_key: &SymmetricKey,
        account: AccountId,
        epoch: u64,
    ) -> Result<SealedKeyring, VaultError> {
        self.seal_as(user_key, &WrapContext::AccountKeyring { account, epoch })
    }

    pub(crate) fn seal_as(
        &self,
        user_key: &SymmetricKey,
        context: &WrapContext,
    ) -> Result<SealedKeyring, VaultError> {
        let plaintext = encode_secret(
            &WireKeyring {
                ask: SecretBytes(Zeroizing::new(self.ask.to_vec())),
                uek: SecretBytes(Zeroizing::new(self.uek.to_vec())),
                seal_pub: self
                    .recovery
                    .as_ref()
                    .map(|recovery| ByteArray::new(recovery.seal.to_bytes())),
                sign_pub: self
                    .recovery
                    .as_ref()
                    .map(|recovery| ByteArray::new(recovery.sign.to_bytes())),
                backup_auth: self
                    .backup_auth
                    .as_ref()
                    .map(|auth| SecretBytes(Zeroizing::new(auth.to_vec()))),
                restored_vault: self
                    .restored_vault
                    .as_ref()
                    .map(|key| SecretBytes(Zeroizing::new(key.to_vec()))),
            },
            MAX_KEYRING_LEN,
        );
        let nonce = Nonce::generate()?;
        let ciphertext = obsidian_crypto::encrypt(
            &user_key.derive(Purpose::AccountKeyring),
            &nonce,
            &context.aad(),
            &plaintext,
        )?;
        Ok(SealedKeyring { nonce, ciphertext })
    }

    pub(crate) fn open(
        user_key: &SymmetricKey,
        account: AccountId,
        epoch: u64,
        sealed: &SealedKeyring,
    ) -> Result<Self, VaultError> {
        Self::open_as(
            user_key,
            &WrapContext::AccountKeyring { account, epoch },
            sealed,
        )
    }

    pub(crate) fn open_as(
        user_key: &SymmetricKey,
        context: &WrapContext,
        sealed: &SealedKeyring,
    ) -> Result<Self, VaultError> {
        let plaintext = obsidian_crypto::decrypt(
            &user_key.derive(Purpose::AccountKeyring),
            &sealed.nonce,
            &context.aad(),
            &sealed.ciphertext,
        )?;
        let wire: WireKeyring = decode_canonical(plaintext.as_bytes(), MAX_KEYRING_LEN).map_err(
            |error| match error {
                VaultError::Malformed | VaultError::NonCanonical => VaultError::UnsupportedVersion,
                other => other,
            },
        )?;
        let seed = |bytes: &SecretBytes| -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
            let mut seed = Zeroizing::new([0; KEY_LEN]);
            if bytes.0.len() != KEY_LEN {
                return Err(VaultError::InvalidField);
            }
            seed.copy_from_slice(&bytes.0);
            Ok(seed)
        };
        let recovery = match (wire.seal_pub, wire.sign_pub) {
            (Some(seal), Some(sign)) => Some(RecoveryPublic {
                seal: SealingPublicKey::from_bytes(seal.into_array())?,
                sign: VerifyingKey::from_bytes(&sign.into_array())?,
            }),
            (None, None) => None,
            _ => return Err(VaultError::Malformed),
        };
        let backup_auth = wire.backup_auth.map(|bytes| seed(&bytes)).transpose()?;
        if recovery.is_some() != backup_auth.is_some() {
            return Err(VaultError::Malformed);
        }
        Ok(Self {
            uek: seed(&wire.uek)?,
            ask: seed(&wire.ask)?,
            recovery,
            backup_auth,
            restored_vault: wire.restored_vault.map(|bytes| seed(&bytes)).transpose()?,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct WireState {
    v: u64,
    ct: ByteBuf,
    nonce: ByteArray<NONCE_LEN>,
    account: ByteArray<ID_LEN>,
    generation: u64,
}

#[derive(Serialize, Deserialize)]
struct WireContents {
    epoch: u64,
    slots: Vec<WireSlot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    stale: Vec<ByteArray<ID_LEN>>,
    server: String,
    vaults: Vec<WirePin>,
    registry: WireRegistryPin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt_key: Option<ByteArray<PUBLIC_KEY_LEN>>,
    suite_floor: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    password_reentry: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    restored: Vec<WireRestored>,
}

#[derive(Serialize, Deserialize)]
struct WireRestored {
    backup: ByteArray<ID_LEN>,
    target: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireSlot {
    name: String,
    digest: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WirePin {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
    vault: ByteArray<ID_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireRegistryPin {
    seq: u64,
    hash: ByteArray<KEY_LEN>,
}

#[derive(Serialize, Deserialize)]
struct WireKeyring {
    ask: SecretBytes,
    uek: SecretBytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seal_pub: Option<ByteArray<SEALING_PUBLIC_KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sign_pub: Option<ByteArray<PUBLIC_KEY_LEN>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_auth: Option<SecretBytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restored_vault: Option<SecretBytes>,
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use obsidian_crypto::{Purpose, RecoveryKey};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    #[test]
    fn a_registry_below_the_persisted_suite_floor_is_refused() {
        use crate::registry::TEST_SUITE;
        use crate::store::check_account;
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/registry.json"
        ))
        .unwrap();
        let cases = &vectors["suite_floor"];
        let entries = |list: &serde_json::Value| -> Vec<Vec<u8>> {
            list.as_array()
                .unwrap()
                .iter()
                .map(|entry| hex::decode(entry["entry_hex"].as_str().unwrap()).unwrap())
                .collect()
        };
        let prefix = cases["prefix"].as_u64().unwrap() as usize;
        let chain = |extra: &[Vec<u8>]| {
            let chain = [&entries(&vectors["entries"])[..prefix], extra].concat();
            Registry::from_entries(chain.iter().map(Vec::as_slice)).unwrap()
        };
        let two = Suite::Two.id();
        let raised = chain(&entries(&cases["entries"])[..1]);
        let stale: Vec<_> = cases["stale"]["chains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| chain(&entries(&case["entries"])))
            .collect();
        assert_eq!(stale.len(), 2);
        let mut state = AccountState {
            account: raised.account(),
            generation: 1,
            epoch: raised.epoch(),
            registry: (0, [0; KEY_LEN]),
            suite_floor: two,
            vaults: BTreeMap::new(),
            restored: BTreeMap::new(),
            slots: BTreeMap::new(),
            stale: BTreeSet::new(),
            password_reentry: false,
            server: raised.server().to_owned(),
            receipt_key: raised.receipt_key(),
        };
        state.pin_registry(&raised);
        assert_eq!(
            state.suite_floor,
            cases["stale"]["pinned_floor"].as_u64().unwrap()
        );
        assert!(check_account(&raised, &state).is_ok());
        for served in &stale {
            assert_eq!(
                check_account(served, &state)
                    .err()
                    .map(crate::tests::error_name),
                cases["stale"]["error"].as_str()
            );
        }
        state.pin_registry(&stale[0]);
        assert_eq!(state.suite_floor, TEST_SUITE);
        let user_key = SymmetricKey::from_bytes([0x55; KEY_LEN]);
        let store = StoreId([0x5a; ID_LEN]);
        let reopened =
            AccountState::open(&user_key, store, &state.seal(&user_key, store).unwrap()).unwrap();
        assert_eq!(reopened.suite_floor, TEST_SUITE);
        state.suite_floor = 3;
        assert_eq!(
            AccountState::open(&user_key, store, &state.seal(&user_key, store).unwrap()).err(),
            Some(VaultError::UnsupportedSuite)
        );
    }

    #[test]
    fn the_keyring_opens_only_for_its_account_and_epoch() {
        let user_key = SymmetricKey::from_bytes([0x55; KEY_LEN]);
        let account = AccountId([0x0a; ID_LEN]);
        let recovery_key = RecoveryKey::from_key(SymmetricKey::from_bytes([5; KEY_LEN]));
        let recovery = RecoveryPublic {
            seal: recovery_key.sealing_key().unwrap().public_key(),
            sign: recovery_key.signing_key().verifying_key(),
        };
        let backup_auth = recovery_key
            .key()
            .derive(Purpose::BackupAuth)
            .mac_bytes()
            .unwrap();
        let keyring = Keyring::generate(None)
            .unwrap()
            .with_recovery(Some(recovery.clone()), Some(backup_auth.clone()))
            .unwrap();
        let sealed = keyring.seal(&user_key, account, 0).unwrap();
        let opened = Keyring::open(&user_key, account, 0, &sealed).unwrap();
        assert_eq!(opened.recovery, Some(recovery));
        assert_eq!(opened.backup_auth(), Some(backup_auth));
        assert_eq!((*opened.uek, *opened.ask), (*keyring.uek, *keyring.ask));
        assert_ne!(*keyring.uek, *keyring.ask);
        for (key, account, epoch) in [
            (SymmetricKey::from_bytes([0x56; KEY_LEN]), account, 0),
            (
                SymmetricKey::from_bytes([0x55; KEY_LEN]),
                AccountId([0x0b; ID_LEN]),
                0,
            ),
            (SymmetricKey::from_bytes([0x55; KEY_LEN]), account, 1),
        ] {
            assert!(Keyring::open(&key, account, epoch, &sealed).is_err());
        }
        let cleared = keyring
            .with_recovery(None, None)
            .unwrap()
            .seal(&user_key, account, 0)
            .unwrap();
        assert_eq!(
            Keyring::open(&user_key, account, 0, &cleared)
                .unwrap()
                .recovery,
            None
        );
    }

    #[test]
    fn the_restored_vault_key_outlives_the_user_key_that_made_it() {
        let first = SymmetricKey::from_bytes([0x55; KEY_LEN]);
        let next = SymmetricKey::from_bytes([0x56; KEY_LEN]);
        let account = AccountId([0x0a; ID_LEN]);
        let sealed = Keyring::generate(None)
            .unwrap()
            .seal(&first, account, 0)
            .unwrap();
        let legacy = Keyring::open(&first, account, 0, &sealed).unwrap();
        let derived = first.derive(Purpose::RestoredVault).mac_bytes().unwrap();
        let key = legacy.restored_vault_key(&first).unwrap();
        assert_eq!(key.mac_bytes().unwrap(), derived);
        let rotated = Keyring::generate(None)
            .unwrap()
            .keeping_restored_vault_key(&key)
            .unwrap()
            .with_recovery(None, None)
            .unwrap()
            .seal(&next, account, 1)
            .unwrap();
        let opened = Keyring::open(&next, account, 1, &rotated).unwrap();
        let kept = opened.restored_vault_key(&next).unwrap();
        assert_eq!(kept.mac_bytes().unwrap(), derived);
        assert_ne!(
            next.derive(Purpose::RestoredVault).mac_bytes().unwrap(),
            derived
        );
    }

    #[test]
    fn keyring_open_rejects_mismatched_recovery_and_backup_auth() {
        let user_key = SymmetricKey::from_bytes([0x55; KEY_LEN]);
        let account = AccountId([0x0a; ID_LEN]);
        let recovery_key = RecoveryKey::from_key(SymmetricKey::from_bytes([5; KEY_LEN]));
        let recovery = RecoveryPublic {
            seal: recovery_key.sealing_key().unwrap().public_key(),
            sign: recovery_key.signing_key().verifying_key(),
        };
        let backup_auth = recovery_key
            .key()
            .derive(Purpose::BackupAuth)
            .mac_bytes()
            .unwrap();
        let base = Keyring::generate(None).unwrap();
        assert_eq!(
            base.with_recovery(Some(recovery.clone()), None).err(),
            Some(VaultError::InvalidField)
        );
        assert_eq!(
            base.with_recovery(None, Some(backup_auth.clone())).err(),
            Some(VaultError::InvalidField)
        );
        let seal_wire = |wire: &WireKeyring| {
            let plaintext = encode_secret(wire, 256);
            let nonce = Nonce::generate().unwrap();
            let ciphertext = obsidian_crypto::encrypt(
                &user_key.derive(Purpose::AccountKeyring),
                &nonce,
                &WrapContext::AccountKeyring { account, epoch: 0 }.aad(),
                &plaintext,
            )
            .unwrap();
            SealedKeyring { nonce, ciphertext }
        };
        let recovery_without_auth = seal_wire(&WireKeyring {
            ask: SecretBytes(Zeroizing::new(base.ask.to_vec())),
            uek: SecretBytes(Zeroizing::new(base.uek.to_vec())),
            seal_pub: Some(ByteArray::new(recovery.seal.to_bytes())),
            sign_pub: Some(ByteArray::new(recovery.sign.to_bytes())),
            backup_auth: None,
            restored_vault: None,
        });
        assert_eq!(
            Keyring::open(&user_key, account, 0, &recovery_without_auth).err(),
            Some(VaultError::Malformed)
        );
        let auth_without_recovery = seal_wire(&WireKeyring {
            ask: SecretBytes(Zeroizing::new(base.ask.to_vec())),
            uek: SecretBytes(Zeroizing::new(base.uek.to_vec())),
            seal_pub: None,
            sign_pub: None,
            backup_auth: Some(SecretBytes(Zeroizing::new(backup_auth.to_vec()))),
            restored_vault: None,
        });
        assert_eq!(
            Keyring::open(&user_key, account, 0, &auth_without_recovery).err(),
            Some(VaultError::Malformed)
        );
        let short_auth = seal_wire(&WireKeyring {
            ask: SecretBytes(Zeroizing::new(base.ask.to_vec())),
            uek: SecretBytes(Zeroizing::new(base.uek.to_vec())),
            seal_pub: Some(ByteArray::new(recovery.seal.to_bytes())),
            sign_pub: Some(ByteArray::new(recovery.sign.to_bytes())),
            backup_auth: Some(SecretBytes(Zeroizing::new(vec![0xaa; KEY_LEN - 1]))),
            restored_vault: None,
        });
        assert_eq!(
            Keyring::open(&user_key, account, 0, &short_auth).err(),
            Some(VaultError::InvalidField)
        );
    }

    #[test]
    fn a_v1_0_0_keyring_byte_fixture_opens_and_falls_back_to_user_key_subkey() {
        let user_key = SymmetricKey::from_bytes([0x55; KEY_LEN]);
        let account = AccountId([0x0a; ID_LEN]);
        let ask = [0x11; KEY_LEN];
        let uek = [0x22; KEY_LEN];
        let mut fixture = Vec::new();
        fixture.push(0xa2);
        fixture.push(0x63);
        fixture.extend_from_slice(b"ask");
        fixture.extend_from_slice(&[0x58, 0x20]);
        fixture.extend_from_slice(&ask);
        fixture.push(0x63);
        fixture.extend_from_slice(b"uek");
        fixture.extend_from_slice(&[0x58, 0x20]);
        fixture.extend_from_slice(&uek);
        let nonce = Nonce::generate().unwrap();
        let ciphertext = obsidian_crypto::encrypt(
            &user_key.derive(Purpose::AccountKeyring),
            &nonce,
            &WrapContext::AccountKeyring { account, epoch: 0 }.aad(),
            &fixture,
        )
        .unwrap();
        let sealed = SealedKeyring { nonce, ciphertext };
        let opened = Keyring::open(&user_key, account, 0, &sealed).unwrap();
        assert!(!opened.holds_restored_vault_key());
        assert_eq!(*opened.ask, ask);
        assert_eq!(*opened.uek, uek);
        assert_eq!(
            *opened
                .restored_vault_key(&user_key)
                .unwrap()
                .mac_bytes()
                .unwrap(),
            *user_key.derive(Purpose::RestoredVault).mac_bytes().unwrap()
        );
    }

    pub(in crate::store) fn unsupported_keyring(
        user_key: &SymmetricKey,
        context: &WrapContext,
    ) -> SealedKeyring {
        let map = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("ask".to_owned()),
                ciborium::Value::Bytes(vec![0x11; KEY_LEN]),
            ),
            (
                ciborium::Value::Text("uek".to_owned()),
                ciborium::Value::Bytes(vec![0x22; KEY_LEN]),
            ),
            (
                ciborium::Value::Text("future".to_owned()),
                ciborium::Value::Integer(1.into()),
            ),
        ]);
        let mut plaintext = Vec::new();
        ciborium::into_writer(&map, &mut plaintext).unwrap();
        let nonce = Nonce::generate().unwrap();
        let ciphertext = obsidian_crypto::encrypt(
            &user_key.derive(Purpose::AccountKeyring),
            &nonce,
            &context.aad(),
            &plaintext,
        )
        .unwrap();
        SealedKeyring { nonce, ciphertext }
    }

    #[test]
    fn a_keyring_with_an_unknown_field_reports_unsupported_version() {
        let user_key = SymmetricKey::from_bytes([0x55; KEY_LEN]);
        let account = AccountId([0x0a; ID_LEN]);
        let sealed = unsupported_keyring(
            &user_key,
            &WrapContext::AccountKeyring { account, epoch: 0 },
        );
        assert_eq!(
            Keyring::open(&user_key, account, 0, &sealed).err(),
            Some(VaultError::UnsupportedVersion)
        );
    }

    #[test]
    fn emergency_retention_clears_recovery_and_restored_vault_key() {
        let user_key = SymmetricKey::from_bytes([0x55; KEY_LEN]);
        let recovery_key = RecoveryKey::generate().unwrap();
        let recovery = RecoveryPublic {
            seal: recovery_key.sealing_key().unwrap().public_key(),
            sign: recovery_key.signing_key().verifying_key(),
        };
        let keyring = Keyring::generate(Some((recovery, Zeroizing::new([0x33; KEY_LEN]))))
            .unwrap()
            .keeping_restored_vault_key(&user_key.derive(Purpose::RestoredVault))
            .unwrap();
        assert!(keyring.holds_restored_vault_key());
        assert!(keyring.recovery.is_some());
        let retained = keyring.for_emergency_retention().unwrap();
        assert!(!retained.holds_restored_vault_key());
        assert!(retained.recovery.is_none());
        assert!(retained.backup_auth().is_none());
        assert_eq!(
            retained.public_keys().unwrap(),
            keyring.public_keys().unwrap()
        );
    }

    #[test]
    fn the_account_state_round_trips_and_binds_its_generation() {
        let user_key = SymmetricKey::from_bytes([0x55; KEY_LEN]);
        let store = StoreId([0x5a; ID_LEN]);
        let state = AccountState {
            account: AccountId([0x0a; ID_LEN]),
            generation: 3,
            epoch: 0,
            registry: (4, [1; KEY_LEN]),
            suite_floor: crate::registry::TEST_SUITE,
            vaults: BTreeMap::from([(VaultId([2; ID_LEN]), (5, [3; KEY_LEN]))]),
            slots: BTreeMap::from([("password".to_owned(), [4; KEY_LEN])]),
            stale: BTreeSet::new(),
            password_reentry: false,
            restored: BTreeMap::new(),
            server: LOCAL_SERVER.to_owned(),
            receipt_key: None,
        };
        let with_fallback = AccountState {
            stale: BTreeSet::from([DeviceId([6; ID_LEN]), DeviceId([7; ID_LEN])]),
            password_reentry: true,
            restored: BTreeMap::from([(VaultId([8; ID_LEN]), VaultId([9; ID_LEN]))]),
            ..state.clone()
        };
        let sealed = with_fallback.seal(&user_key, store).unwrap();
        assert_eq!(
            AccountState::open(&user_key, store, &sealed).unwrap(),
            with_fallback
        );
        let sealed = state.seal(&user_key, store).unwrap();
        assert_eq!(
            AccountState::open(&user_key, store, &sealed).unwrap(),
            state
        );
        let mut wire: ciborium::Value = ciborium::from_reader(&sealed[..]).unwrap();
        for (key, value) in wire.as_map_mut().unwrap() {
            if key.as_text() == Some("generation") {
                *value = ciborium::Value::Integer(2.into());
            }
        }
        let mut regenerated = Vec::new();
        ciborium::into_writer(&wire, &mut regenerated).unwrap();
        assert!(AccountState::open(&user_key, store, &regenerated).is_err());
        let pinned = AccountState {
            server: "https://sync.example.com/obsidian".to_owned(),
            receipt_key: Some(
                SigningKey::from_seed(SymmetricKey::from_bytes([0x71; KEY_LEN])).verifying_key(),
            ),
            password_reentry: true,
            ..with_fallback
        };
        let sealed = pinned.seal(&user_key, store).unwrap();
        assert_eq!(
            AccountState::open(&user_key, store, &sealed).unwrap(),
            pinned
        );
        assert_eq!(
            AccountState {
                server: "https://sync.example.com".to_owned(),
                receipt_key: None,
                ..state
            }
            .seal(&user_key, store)
            .err(),
            Some(VaultError::InvalidField)
        );
    }
}
