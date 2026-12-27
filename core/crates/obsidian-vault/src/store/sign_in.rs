use obsidian_crypto::{KEY_LEN, NONCE_LEN, RecoveryId, TAG_LEN, decrypt_keys, encrypt_keys};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use super::*;
use crate::ID_LEN;
use crate::cbor::decode_canonical;

const SIGN_IN_VERSION: u64 = 1;
const MAX_SIGN_IN_LEN: usize = 1024;
const SEALED_LEN: usize = 2 * KEY_LEN + TAG_LEN;

pub struct SignInIdentity {
    device: DeviceId,
    signer: SigningKey,
}

impl SignInIdentity {
    pub fn open(
        user_key: &SymmetricKey,
        account: AccountId,
        sealed: &[u8],
    ) -> Result<(Self, u64), VaultError> {
        open_identity(user_key, account, sealed)
    }

    pub fn device(&self) -> DeviceId {
        self.device
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signer
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignInBehind {
    pub removed: Option<DeviceId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInReplaced {
    pub devices: Vec<DeviceId>,
    pub removed: Vec<DeviceId>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireNotices {
    behind: Option<ByteBuf>,
    replaced: Vec<ByteArray<ID_LEN>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSignInIdentity {
    v: u64,
    ct: ByteArray<SEALED_LEN>,
    epoch: u64,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
    device: ByteArray<ID_LEN>,
    account: ByteArray<ID_LEN>,
}

pub(super) fn seal_identity(
    user_key: &SymmetricKey,
    account: AccountId,
    epoch: u64,
    identity: &Identity,
    nonce: Nonce,
) -> Result<Vec<u8>, VaultError> {
    let context = WrapContext::SignInIdentity {
        device: identity.device,
        account,
        epoch,
    };
    let ciphertext = encrypt_keys(
        &user_key.derive(Purpose::KeyWrap),
        &nonce,
        &context.aad(),
        &[identity.signer.seed(), &identity.encryption],
    )?;
    Ok(encode(&WireSignInIdentity {
        v: SIGN_IN_VERSION,
        ct: ByteArray::new(
            ciphertext
                .try_into()
                .map_err(|_| VaultError::InvalidField)?,
        ),
        epoch,
        nonce: ByteArray::new(*nonce.as_bytes()),
        suite: Suite::Two.id(),
        device: ByteArray::new(identity.device.0),
        account: ByteArray::new(account.0),
    }))
}

fn decode_identity(sealed: &[u8]) -> Result<WireSignInIdentity, VaultError> {
    let wire: WireSignInIdentity = decode_canonical(sealed, MAX_SIGN_IN_LEN)?;
    if wire.v != SIGN_IN_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    Suite::from_id(wire.suite).ok_or(VaultError::UnsupportedSuite)?;
    Ok(wire)
}

pub fn sign_in_identity_epoch(sealed: &[u8]) -> Result<u64, VaultError> {
    Ok(decode_identity(sealed)?.epoch)
}

pub fn sign_in_identity_device(sealed: &[u8]) -> Result<(AccountId, DeviceId), VaultError> {
    let wire = decode_identity(sealed)?;
    Ok((
        AccountId(wire.account.into_array()),
        DeviceId(wire.device.into_array()),
    ))
}

fn open_identity(
    user_key: &SymmetricKey,
    account: AccountId,
    sealed: &[u8],
) -> Result<(SignInIdentity, u64), VaultError> {
    let wire = decode_identity(sealed)?;
    if wire.account.into_array() != account.0 {
        return Err(VaultError::Tampered);
    }
    let device = DeviceId(wire.device.into_array());
    let context = WrapContext::SignInIdentity {
        device,
        account,
        epoch: wire.epoch,
    };
    let mut keys = decrypt_keys(
        &user_key.derive(Purpose::KeyWrap),
        &Nonce::from_bytes(wire.nonce.into_array()),
        &context.aad(),
        &wire.ct.into_array(),
        2,
    )?
    .into_iter();
    let seed = keys.next().ok_or(VaultError::InvalidField)?;
    Ok((
        SignInIdentity {
            device,
            signer: SigningKey::from_seed(seed),
        },
        wire.epoch,
    ))
}

impl VaultStore {
    pub fn account_root_key(
        &self,
        credential: AccountCredential<'_>,
    ) -> Result<(SymmetricKey, u64), VaultError> {
        let opened = self.reauthenticated(&Unlock::Account(credential))?;
        Ok((opened.user_key, self.registry.epoch()))
    }

    fn sign_in_notices(&self) -> Result<(Option<SignInBehind>, Option<Vec<DeviceId>>), VaultError> {
        let Some(slot) = db::slot(&self.connection, SIGN_IN_BEHIND_SLOT)? else {
            return Ok((None, None));
        };
        let behind = |removed: &[u8]| {
            Ok::<_, VaultError>(SignInBehind {
                removed: match removed {
                    [] => None,
                    device => Some(DeviceId(
                        device.try_into().map_err(|_| VaultError::InvalidField)?,
                    )),
                },
            })
        };
        if matches!(slot.len(), 0 | ID_LEN) {
            return Ok((Some(behind(&slot)?), None));
        }
        let wire: WireNotices = decode_canonical(&slot, slot.len())?;
        let replaced = wire.replaced.into_iter();
        Ok((
            wire.behind.map(|removed| behind(&removed)).transpose()?,
            Some(replaced.map(|id| DeviceId(id.into_array())).collect()),
        ))
    }

    fn set_sign_in_notices(
        &mut self,
        behind: Option<SignInBehind>,
        replaced: Option<Vec<DeviceId>>,
    ) -> Result<(), VaultError> {
        if self.sign_in_notices()? == (behind, replaced.clone()) {
            return Ok(());
        }
        let behind = behind.map(|behind| behind.removed.map_or(Vec::new(), |id| id.0.to_vec()));
        let slot = match replaced {
            None => behind,
            Some(replaced) => Some(encode(&WireNotices {
                behind: behind.map(ByteBuf::from),
                replaced: replaced
                    .into_iter()
                    .map(|id| ByteArray::new(id.0))
                    .collect(),
            })),
        };
        self.apply(vec![emergency::slot_change(SIGN_IN_BEHIND_SLOT, slot)])
    }

    pub fn sign_in_behind(&self) -> Result<Option<SignInBehind>, VaultError> {
        Ok(self.sign_in_notices()?.0)
    }

    pub fn set_sign_in_behind(&mut self, behind: Option<SignInBehind>) -> Result<(), VaultError> {
        let (_, replaced) = self.sign_in_notices()?;
        self.set_sign_in_notices(behind, replaced)
    }

    pub fn sign_in_replaced(&self) -> Result<Option<SignInReplaced>, VaultError> {
        let (_, replaced) = self.sign_in_notices()?;
        Ok(replaced.map(|named| {
            let (mut devices, mut removed): (Vec<_>, Vec<_>) = named
                .into_iter()
                .partition(|device| self.registry.joined_as_sign_in_identity(*device));
            devices.retain(|device| self.registry.active(*device).is_some());
            removed.retain(|device| self.registry.current(*device).is_none());
            SignInReplaced { devices, removed }
        }))
    }

    pub fn dismiss_sign_in_replaced(&mut self) -> Result<(), VaultError> {
        let (behind, _) = self.sign_in_notices()?;
        self.set_sign_in_notices(behind, None)
    }

    pub fn raise_sign_in_replaced(&mut self, stored: &[u8]) -> Result<(), VaultError> {
        let named = sign_in_identity_device(stored).map(|(_, device)| device);
        let (behind, earlier) = self.sign_in_notices()?;
        let mut devices = earlier.unwrap_or_default();
        devices.extend(
            self.registry
                .active_devices()
                .filter(|device| !devices.contains(device))
                .filter(|device| {
                    self.registry.joined_as_sign_in_identity(*device) != (named == Ok(*device))
                })
                .collect::<Vec<_>>(),
        );
        self.set_sign_in_notices(behind, Some(devices))
    }

    pub fn holds_sign_in_identity(&self, stored: &[u8]) -> Result<bool, VaultError> {
        match open_identity(&self.user_key, self.registry.account(), stored) {
            Ok((identity, epoch)) => Ok(epoch == self.registry.epoch()
                && self.registry.active(identity.device) == Some(identity.signer.verifying_key())
                && self.registry.joined_as_sign_in_identity(identity.device)),
            Err(error @ (VaultError::UnsupportedVersion | VaultError::UnsupportedSuite)) => {
                Err(error)
            }
            Err(_) => Ok(false),
        }
    }

    pub fn sign_in_identity_was_used(&self) -> bool {
        self.registry.signed_in_with_an_identity()
    }

    pub fn require_matching_signup_key(&self, server_key: &SymmetricKey) -> Result<(), VaultError> {
        if self.user_key.user_key_id() != server_key.user_key_id() {
            return Err(VaultError::SignupKeyMismatch);
        }
        Ok(())
    }

    pub fn recovery_target(&self) -> Option<(SealingPublicKey, RecoveryId)> {
        Some((
            self.recovery_public.clone()?,
            RecoveryId::from_bytes(self.registry.recovery()?.id),
        ))
    }

    pub fn prepare_sign_in_identity(
        &self,
        state: &mut SyncState,
        credential: Unlock<'_>,
    ) -> Result<Vec<u8>, VaultError> {
        let local = self.sync_state()?;
        if local.registry_head() != state.registry_head()
            || local.account() != state.account()
            || local.device() != state.device()
            || state.registry_receipt().is_none()
            || state.server_pin().is_none()
        {
            return Err(VaultError::Stale);
        }
        let opened = self.reauthenticated(&credential)?;
        let identity = Identity::generate()?;
        let mut registry = state.registry.clone();
        let entry = registry.append(
            EntryKind::AddDevice {
                device: identity.device,
                key: identity.signer.verifying_key(),
                encryption: Some(identity.encryption_public()?),
                via: Via::PasswordCredential,
                browser: false,
            },
            Signer::Device(self.device),
            &[&self.signer],
        )?;
        if !registry.within_cap() {
            return Err(VaultError::TooLarge);
        }
        self.check_current()?;
        let sealed = seal_identity(
            &opened.user_key,
            registry.account(),
            registry.epoch(),
            &identity,
            Nonce::generate()?,
        )?;
        state.registry = registry;
        state.entries.push(entry);
        Ok(sealed)
    }
}

impl SyncState {
    pub fn open_sign_in_registry(
        entries: Vec<Vec<u8>>,
        account: AccountId,
        user_key: &SymmetricKey,
        identity: &SignInIdentity,
        epoch: u64,
    ) -> Result<Self, VaultError> {
        let registry = Registry::from_entries(entries.iter().map(Vec::as_slice))?;
        if registry.account() != account
            || registry.epoch() != epoch
            || registry.active(identity.device) != Some(identity.signer.verifying_key())
            || registry
                .vaults()
                .values()
                .any(|kind| *kind == VaultKind::Organisation)
            || registry
                .user_key_id()
                .is_some_and(|id| id != user_key.user_key_id())
        {
            return Err(VaultError::Tampered);
        }
        let keyring = Keyring::open(
            user_key,
            account,
            epoch,
            registry.keyring().ok_or(VaultError::Tampered)?,
        )?;
        check_account_keys(&registry, &keyring)?;
        Ok(Self {
            registry,
            entries,
            vaults: BTreeMap::new(),
            device: identity.device,
            predecessors: BTreeSet::new(),
            checkpoint: None,
            registry_receipt: None,
            receipts: BTreeMap::new(),
            received: BTreeMap::new(),
            epoch_blob: None,
        })
    }

    pub fn sign_in_device(
        &mut self,
        identity: &SignInIdentity,
        device: DeviceId,
        dsk: VerifyingKey,
        dek: SealingPublicKey,
    ) -> Result<(), VaultError> {
        if self.device != identity.device {
            return Err(VaultError::UnknownSigner);
        }
        let mut registry = self.registry.clone();
        let entry = registry.append(
            EntryKind::AddDevice {
                device,
                key: dsk,
                encryption: Some(dek),
                via: Via::PasswordCredential,
                browser: false,
            },
            Signer::Device(identity.device),
            &[&identity.signer],
        )?;
        if !registry.within_cap() {
            return Err(VaultError::TooLarge);
        }
        self.registry = registry;
        self.entries.push(entry);
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const DEVICE: DeviceId = DeviceId([0xd4; ID_LEN]);
    const ACCOUNT: AccountId = AccountId([0xa1; ID_LEN]);

    fn identity() -> Identity {
        Identity {
            device: DEVICE,
            signer: SigningKey::from_seed(SymmetricKey::from_bytes([0x71; KEY_LEN])),
            encryption: SymmetricKey::from_bytes([0x72; KEY_LEN]),
        }
    }

    fn render() -> Value {
        let user_key = SymmetricKey::from_bytes([0x70; KEY_LEN]);
        let sealed = seal_identity(
            &user_key,
            ACCOUNT,
            3,
            &identity(),
            Nonce::from_bytes([0x73; NONCE_LEN]),
        )
        .unwrap();
        json!({
            "description": "Sign-in identity: deterministic CBOR {v, ct, epoch, nonce, suite, device, account}; ct is XChaCha20-Poly1305 of the device signing seed || device encryption (X-Wing) seed under HKDF-SHA-256(user key, \"obsidian/v1/key-wrap\"); aad is the deterministic CBOR map {v, kind: \"sign-in-identity\", epoch, label: \"obsidian/v1/sign-in-identity\", suite, device, account}. The server keeps it and returns it only after an OPAQUE login",
            "confirmed_by": "aad and structure rebuilt by the standard library in spec/tools/check_vectors.py; ciphertext produced by the Rust core only",
            "user_key_hex": hex::encode([0x70u8; KEY_LEN]),
            "signing_public_hex": hex::encode(identity().signer.verifying_key().to_bytes()),
            "nonce_hex": hex::encode([0x73u8; NONCE_LEN]),
            "device_id_hex": hex::encode(DEVICE.0),
            "account_id_hex": hex::encode(ACCOUNT.0),
            "epoch": 3,
            "aad_hex": hex::encode(WrapContext::SignInIdentity { device: DEVICE, account: ACCOUNT, epoch: 3 }.aad()),
            "sealed_hex": hex::encode(sealed),
        })
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../../../spec/vectors/vault/sign-in-identity.json"
        ))
        .unwrap()
    }

    #[test]
    #[ignore]
    fn print_vectors() {
        println!("{}", serde_json::to_string_pretty(&render()).unwrap());
    }

    #[test]
    fn the_sign_in_identity_matches_the_shared_vector() {
        assert_eq!(render(), vectors());
    }

    #[test]
    fn a_sign_in_identity_opens_only_for_its_user_key_and_account() {
        let sealed = hex::decode(vectors()["sealed_hex"].as_str().unwrap()).unwrap();
        let user_key = SymmetricKey::from_bytes([0x70; KEY_LEN]);
        let (opened, epoch) = open_identity(&user_key, ACCOUNT, &sealed).unwrap();
        assert_eq!((opened.device, epoch), (DEVICE, 3));
        assert_eq!(
            opened.signer.verifying_key(),
            identity().signer.verifying_key()
        );
        assert_eq!(sign_in_identity_device(&sealed).unwrap(), (ACCOUNT, DEVICE));
        let other_key = SymmetricKey::from_bytes([0x74; KEY_LEN]);
        assert!(open_identity(&other_key, ACCOUNT, &sealed).is_err());
        assert!(open_identity(&user_key, AccountId([0xa2; ID_LEN]), &sealed).is_err());
        for index in [3, sealed.len() - 40, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[index] ^= 1;
            assert!(open_identity(&user_key, ACCOUNT, &tampered).is_err());
        }
    }
    fn identity_of(store: &mut VaultStore) -> Identity {
        joined(store, Via::PasswordCredential, None)
    }

    fn joined(store: &mut VaultStore, via: Via, adder: Option<&Identity>) -> Identity {
        let (adder, key) = adder.map_or((store.device, &store.signer), |adder| {
            (adder.device, &adder.signer)
        });
        let identity = Identity::generate().unwrap();
        let entry = store
            .registry
            .clone()
            .append(
                EntryKind::AddDevice {
                    device: identity.device,
                    key: identity.signer.verifying_key(),
                    encryption: Some(identity.encryption_public().unwrap()),
                    via,
                    browser: false,
                },
                Signer::Device(adder),
                &[key],
            )
            .unwrap();
        store.apply(vec![Change::Registry(entry)]).unwrap();
        identity
    }

    fn revoke(store: &mut VaultStore, device: DeviceId) {
        let last = BTreeMap::new();
        store
            .registry
            .append(
                EntryKind::RevokeDevice { device, last },
                Signer::Device(store.device),
                &[&store.signer],
            )
            .unwrap();
    }

    fn replace(store: &mut VaultStore, old: &Identity, new: &Identity) {
        let entry = store
            .registry
            .clone()
            .append(
                EntryKind::ReplaceDevice {
                    old: old.device,
                    new: new.device,
                    last: BTreeMap::new(),
                },
                Signer::Device(new.device),
                &[&new.signer, &old.signer],
            )
            .unwrap();
        store.apply(vec![Change::Registry(entry)]).unwrap();
    }

    fn sealed_at(store: &VaultStore, identity: &Identity, epoch: u64) -> Vec<u8> {
        seal_identity(
            &store.user_key,
            store.registry.account(),
            epoch,
            identity,
            Nonce::generate().unwrap(),
        )
        .unwrap()
    }

    const PASSWORD: &[u8] = b"correct horse battery";

    fn created(fixture: &crate::store::tests::Fixture) -> VaultStore {
        let protection =
            Protection::Password(PASSWORD, obsidian_crypto::Argon2Profile::Constrained);
        VaultStore::create(&fixture.path, protection).unwrap()
    }

    #[test]
    fn only_the_registered_identity_at_the_current_epoch_is_held() {
        let fixture = crate::store::tests::fixture();
        let mut store = created(&fixture);
        let genuine = identity_of(&mut store);
        let epoch = store.registry.epoch();
        let sealed = sealed_at(&store, &genuine, epoch);
        assert_eq!(store.holds_sign_in_identity(&sealed), Ok(true));
        assert_eq!(
            store.holds_sign_in_identity(&sealed_at(&store, &genuine, epoch + 1)),
            Ok(false)
        );
        let stranger = Identity::generate().unwrap();
        assert_eq!(
            store.holds_sign_in_identity(&sealed_at(&store, &stranger, epoch)),
            Ok(false)
        );
        let posing = Identity {
            device: genuine.device,
            ..stranger
        };
        assert_eq!(
            store.holds_sign_in_identity(&sealed_at(&store, &posing, epoch)),
            Ok(false)
        );
        assert_eq!(store.holds_sign_in_identity(b"garbage"), Ok(false));
        let mut newer = sealed;
        newer[3] = 2;
        assert_eq!(
            store.holds_sign_in_identity(&newer),
            Err(VaultError::UnsupportedVersion)
        );
    }

    #[test]
    fn a_device_that_joined_another_way_is_never_held() {
        let fixture = crate::store::tests::fixture();
        let mut store = created(&fixture);
        let genuine = identity_of(&mut store);
        let paired = joined(&mut store, Via::Pairing, None);
        let signed_in = joined(&mut store, Via::PasswordCredential, Some(&genuine));
        let rotated = joined(&mut store, Via::PasswordCredential, Some(&paired));
        replace(&mut store, &paired, &rotated);
        let next = joined(&mut store, Via::PasswordCredential, Some(&rotated));
        let epoch = store.registry.epoch();
        for (identity, held) in [
            (&genuine, true),
            (&paired, false),
            (&signed_in, false),
            (&rotated, false),
            (&next, true),
        ] {
            let sealed = sealed_at(&store, identity, epoch);
            assert_eq!(store.holds_sign_in_identity(&sealed), Ok(held));
        }
    }

    #[test]
    fn a_named_device_stays_named_until_it_is_removed() {
        let fixture = crate::store::tests::fixture();
        let mut store = created(&fixture);
        let first = identity_of(&mut store);
        let second = identity_of(&mut store);
        let phone = joined(&mut store, Via::PasswordCredential, Some(&first));
        let told = |store: &VaultStore, devices: &[&Identity], removed: &[&Identity]| {
            let replaced = store.sign_in_replaced().unwrap().unwrap();
            let ids = |listed: &[&Identity]| -> BTreeSet<DeviceId> {
                listed.iter().map(|identity| identity.device).collect()
            };
            assert_eq!(replaced.devices.len(), devices.len());
            assert_eq!(BTreeSet::from_iter(replaced.devices), ids(devices));
            assert_eq!(replaced.removed, Vec::from_iter(ids(removed)));
        };
        let raise = |store: &mut VaultStore, named: &Identity| {
            let stored = sealed_at(store, named, 0);
            store.raise_sign_in_replaced(&stored).unwrap();
        };
        raise(&mut store, &first);
        told(&store, &[&second], &[]);
        raise(&mut store, &second);
        told(&store, &[&first, &second], &[]);
        raise(&mut store, &phone);
        told(&store, &[&first, &second], &[]);
        let rotated = joined(&mut store, Via::PasswordCredential, Some(&phone));
        replace(&mut store, &phone, &rotated);
        told(&store, &[&first, &second], &[]);
        revoke(&mut store, rotated.device);
        told(&store, &[&first, &second], &[&phone]);
        revoke(&mut store, second.device);
        told(&store, &[&first], &[&phone]);
    }

    #[test]
    fn both_notices_are_kept_apart_until_each_is_dismissed() {
        let fixture = crate::store::tests::fixture();
        let mut store = created(&fixture);
        let genuine = identity_of(&mut store);
        let slot = |store: &VaultStore| db::slot(&store.connection, SIGN_IN_BEHIND_SLOT).unwrap();
        let behind = |removed| Some(SignInBehind { removed });
        let replaced = |devices: &[DeviceId]| {
            Some(SignInReplaced {
                devices: devices.to_vec(),
                removed: Vec::new(),
            })
        };
        assert_eq!(store.sign_in_replaced(), Ok(None));
        store.set_sign_in_behind(behind(None)).unwrap();
        assert_eq!(slot(&store), Some(Vec::new()));
        store.set_sign_in_behind(behind(Some(DEVICE))).unwrap();
        assert_eq!(slot(&store), Some(DEVICE.0.to_vec()));

        for (kept, named, left) in [
            (None, genuine.device, Vec::new()),
            (behind(Some(DEVICE)), DEVICE, vec![genuine.device]),
            (behind(None), DEVICE, vec![genuine.device]),
            (None, DEVICE, vec![genuine.device]),
            (None, genuine.device, vec![genuine.device]),
        ] {
            store.set_sign_in_behind(kept).unwrap();
            let named = Identity {
                device: named,
                ..identity()
            };
            let stored = sealed_at(&store, &named, 0);
            store.raise_sign_in_replaced(&stored).unwrap();
            store.raise_sign_in_replaced(&stored).unwrap();
            drop(store);
            store = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
            assert_eq!(store.sign_in_behind(), Ok(kept));
            assert_eq!(store.sign_in_replaced(), Ok(replaced(&left)));
        }

        store.raise_sign_in_replaced(b"garbage").unwrap();
        assert_eq!(store.sign_in_replaced(), Ok(replaced(&[genuine.device])));
        store.set_sign_in_behind(behind(Some(DEVICE))).unwrap();
        store.dismiss_sign_in_replaced().unwrap();
        assert_eq!(slot(&store), Some(DEVICE.0.to_vec()));
        store.raise_sign_in_replaced(b"garbage").unwrap();
        store.set_sign_in_behind(None).unwrap();
        assert_eq!(store.sign_in_replaced(), Ok(replaced(&[genuine.device])));
        store.dismiss_sign_in_replaced().unwrap();
        assert_eq!(slot(&store), None);
        drop(store);
        store = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
        assert_eq!(store.sign_in_replaced(), Ok(None));
    }
}
