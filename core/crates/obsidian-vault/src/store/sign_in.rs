use obsidian_crypto::{KEY_LEN, NONCE_LEN, RecoveryId, TAG_LEN, decrypt_keys, encrypt_keys};
use serde::{Deserialize, Serialize};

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

pub fn sign_in_identity_device(sealed: &[u8]) -> Result<(AccountId, DeviceId), VaultError> {
    let wire: WireSignInIdentity = decode_canonical(sealed, MAX_SIGN_IN_LEN)?;
    if wire.v != SIGN_IN_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    Suite::from_id(wire.suite).ok_or(VaultError::UnsupportedSuite)?;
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
    let wire: WireSignInIdentity = decode_canonical(sealed, MAX_SIGN_IN_LEN)?;
    if wire.v != SIGN_IN_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    Suite::from_id(wire.suite).ok_or(VaultError::UnsupportedSuite)?;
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

    pub fn sign_in_behind(&self) -> Result<Option<SignInBehind>, VaultError> {
        let Some(slot) = db::slot(&self.connection, SIGN_IN_BEHIND_SLOT)? else {
            return Ok(None);
        };
        let removed = match slot.as_slice() {
            [] => None,
            device => Some(DeviceId(
                device.try_into().map_err(|_| VaultError::InvalidField)?,
            )),
        };
        Ok(Some(SignInBehind { removed }))
    }

    pub fn set_sign_in_behind(&mut self, behind: Option<SignInBehind>) -> Result<(), VaultError> {
        if self.sign_in_behind()? == behind {
            return Ok(());
        }
        let slot = behind.map(|behind| behind.removed.map_or(Vec::new(), |id| id.0.to_vec()));
        self.apply(vec![emergency::slot_change(SIGN_IN_BEHIND_SLOT, slot)])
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

#[cfg(test)]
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
}
