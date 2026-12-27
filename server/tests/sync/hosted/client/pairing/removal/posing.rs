use obsidian_crypto::{SealingKey, encrypt};
use obsidian_sync::auth::SignInIdentityRequest;
use obsidian_sync::{EpochRotation, EpochWriteRequest, RegistryAppendRequest, RequestProof};
use obsidian_vault::{Rotation, RotationPassword, SignInIdentity, SyncState, WrapContext};
use serde_bytes::{ByteArray, ByteBuf};

use super::super::check::Paired;
use super::*;

const UPLOAD: &str = "/v1/sign-in";
const ENTRY_LABEL: &[u8] = b"obsidian/v1/registry-entry";

type Holder<'a> = (DeviceId, &'a SigningKey);

#[derive(serde::Serialize)]
struct Sealed {
    v: u64,
    ct: ByteArray<80>,
    epoch: u64,
    nonce: ByteArray<24>,
    suite: u64,
    device: ByteArray<16>,
    account: ByteArray<16>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SignedEntry {
    body: ByteBuf,
    sigs: Vec<ByteArray<64>>,
}

#[derive(serde::Serialize)]
struct EntryBody<B> {
    v: u64,
    seq: u64,
    body: B,
    prev: ByteArray<32>,
    r#type: &'static str,
    epoch: u64,
    suite: u64,
    signer: EntrySigner,
    account: ByteArray<16>,
    sig_alg: u64,
    min_suite: u64,
}

#[derive(serde::Serialize)]
struct Added {
    via: &'static str,
    device: ByteArray<16>,
    dek_pub: ByteArray<1216>,
    dsk_pub: ByteArray<32>,
}

#[derive(serde::Serialize)]
struct Replaced {
    new: ByteArray<16>,
    old: ByteArray<16>,
    r#final: [u64; 0],
}

#[derive(serde::Serialize)]
struct EntrySigner {
    device: ByteArray<16>,
}

fn sealed_for(
    root: &SymmetricKey,
    account: obsidian_vault::AccountId,
    epoch: u64,
    device: DeviceId,
) -> Vec<u8> {
    let context = WrapContext::SignInIdentity {
        device,
        account,
        epoch,
    };
    let nonce = Nonce::generate().unwrap();
    let sealed = encrypt(
        &root.derive(Purpose::KeyWrap),
        &nonce,
        &context.aad(),
        &[7; 64],
    );
    encode(&Sealed {
        v: 1,
        ct: ByteArray::new(sealed.unwrap().try_into().unwrap()),
        epoch,
        nonce: ByteArray::new(*nonce.as_bytes()),
        suite: 2,
        device: ByteArray::new(device.0),
        account: ByteArray::new(account.0),
    })
}

impl Place {
    pub(super) fn sign_in_state(&self) -> (SignInIdentity, SyncState) {
        self.posed.store(true, Ordering::SeqCst);
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        let login = self.log_in(old).unwrap();
        let (root, account) = (login.root_key().unwrap(), login.account);
        let account = obsidian_vault::AccountId(account.0);
        let stored = login.finished.identity.as_ref().unwrap();
        let (genuine, epoch) = SignInIdentity::open(&root, account, stored).unwrap();
        self.phone.store.lock();
        let mut store = self.opened(&self.phone);
        let mut client = Client::open(&store).unwrap();
        let mut session = Session::new(Raw(self.wire.clone()));
        session.sync(&mut client, &mut store).unwrap();
        let entries = client.state().registry_entries().to_vec();
        let state =
            SyncState::open_sign_in_registry(entries, account, &root, &genuine, epoch).unwrap();
        (genuine, state)
    }

    pub(super) fn takes_over_a_throwaway(&self) {
        let (genuine, mut state) = self.sign_in_state();
        let throwaway = SigningKey::generate().unwrap();
        let sealing = SealingKey::from_seed(&SymmetricKey::generate().unwrap()).unwrap();
        let device = DeviceId([0x5a; 16]);
        state
            .sign_in_device(
                &genuine,
                device,
                throwaway.verifying_key(),
                sealing.public_key(),
            )
            .unwrap();
        let added = state.registry_entries().last().unwrap().clone();
        let genuine = (genuine.device(), genuine.signing_key());
        self.takes_over(&state, vec![added], (device, &throwaway), genuine);
    }

    pub(super) fn adds(&self, state: &SyncState, signer: Holder) -> (DeviceId, SigningKey) {
        let (device, key) = (DeviceId([0x5b; 16]), SigningKey::generate().unwrap());
        let sealing = SealingKey::from_seed(&SymmetricKey::generate().unwrap()).unwrap();
        let added = Added {
            via: "password-credential",
            device: ByteArray::new(device.0),
            dek_pub: ByteArray::new(sealing.public_key().to_bytes()),
            dsk_pub: ByteArray::new(key.verifying_key().to_bytes()),
        };
        self.append(state, Vec::new(), "add-device", added, &[signer]);
        (device, key)
    }

    pub(super) fn takes_over(
        &self,
        state: &SyncState,
        entries: Vec<Vec<u8>>,
        old: Holder,
        new: Holder,
    ) {
        let replaced = Replaced {
            new: ByteArray::new(new.0.0),
            old: ByteArray::new(old.0.0),
            r#final: [],
        };
        self.append(state, entries, "replace-device", replaced, &[new, old]);
    }

    fn append(
        &self,
        state: &SyncState,
        mut entries: Vec<Vec<u8>>,
        r#type: &'static str,
        body: impl serde::Serialize,
        signers: &[Holder],
    ) {
        let (device, key) = signers[0];
        let account = state.account();
        let (seq, prev) = state.registry_head();
        let body = encode(&EntryBody {
            v: 3,
            seq: seq + 1,
            body,
            prev: ByteArray::new(prev),
            r#type,
            epoch: state.epoch(),
            suite: 2,
            signer: EntrySigner {
                device: ByteArray::new(device.0),
            },
            account: ByteArray::new(account.0),
            sig_alg: 1,
            min_suite: 2,
        });
        let message = [ENTRY_LABEL, &body].concat();
        let sigs = signers
            .iter()
            .map(|(_, key)| ByteArray::new(key.sign(&message).to_bytes()))
            .collect();
        entries.push(encode(&SignedEntry {
            body: ByteBuf::from(body),
            sigs,
        }));
        let body = RegistryAppendRequest {
            deleted: Vec::new(),
            entries,
        }
        .to_cbor()
        .unwrap();
        let stamp = stamp();
        let proof = RequestProof::sign(
            key,
            HttpMethod::Post,
            &format!("{}{REGISTRY}", self.wire.server),
            stamp.now_secs,
            stamp.jti,
            &body,
            account,
            device,
        )
        .unwrap();
        let mut request = HttpRequest::from_proof(&proof);
        request.method = HttpMethod::Post;
        request.body = body;
        let mut session = Session::new(Raw(self.wire.clone()));
        assert_eq!(session.send(request).unwrap().status, 200);
    }

    pub(super) fn rotates_and_names(&self, stolen: &Phone, named: Option<DeviceId>) -> DeviceId {
        self.posed.store(true, Ordering::SeqCst);
        stolen.store.lock();
        let mut store = self.opened(stolen);
        let mut client = Client::open(&store).unwrap();
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        let login = self.log_in(old).unwrap();
        let secret_key = self.secret_key();
        let credential = AccountCredential {
            secret_key: &secret_key,
            password: old,
        };
        let mut session = Session::new(Raw(self.wire.clone()));
        session.sync(&mut client, &mut store).unwrap();
        let genuine = login.finished.identity.as_ref().unwrap();
        let (_, sign_in) = obsidian_vault::sign_in_identity_device(genuine).unwrap();
        let recovery_key = RecoveryKey::generate().unwrap();
        let rotation = Rotation {
            recovery: RotationRecovery::Replace(&recovery_key),
            device_key: None,
            password: Some(RotationPassword::Account(credential)),
        };
        let stamp = stamp();
        let (now, jti) = (stamp.now_secs, stamp.jti);
        let honest =
            EpochRotation::prepare(&client, &mut store, rotation, Some(sign_in), None, stamp)
                .unwrap();
        let own = store.pending_linked_epoch().unwrap().unwrap().device();
        let named = named.unwrap_or(own);
        let (root, epoch) = store.next_account_root_key(credential).unwrap();
        let account = client.state().account();
        let mut body = EpochWriteRequest::from_cbor(honest.request().body()).unwrap();
        body.sign_in = Some(sealed_for(&root, account, epoch, named));
        let body = body.to_cbor().unwrap();
        let signer = store.sync_signer().unwrap();
        let (server, device) = (self.wire.server, store.device_id());
        let url = honest.request().url();
        let proof = RequestProof::sign_with(
            HttpMethod::Post,
            url,
            now,
            jti,
            &body,
            account,
            device,
            |body| Ok(signer.sign_proof(server, account, device, body)?),
        )
        .unwrap();
        let mut request = HttpRequest::from_proof(&proof);
        request.method = HttpMethod::Post;
        request.body = body;
        let answer = session.send(request).unwrap();
        assert!(matches!(answer.status, 200 | 201), "{}", answer.status);
        session
            .change_credential(
                server,
                (login.account, login.login, &login.session_key),
                (&root, epoch),
                credential,
            )
            .unwrap();
        let stored = self.log_in(old).unwrap().finished.identity.unwrap();
        let (_, stored) = obsidian_vault::sign_in_identity_device(&stored).unwrap();
        assert_eq!(stored, named);
        own
    }
}

pub(super) fn naming(identity: &[u8], device: [u8; 16]) -> Vec<u8> {
    let (_, listed) = obsidian_vault::sign_in_identity_device(identity).unwrap();
    let at = identity
        .windows(16)
        .position(|part| part == listed.0)
        .unwrap();
    let mut posing = identity.to_vec();
    posing[at..at + 16].copy_from_slice(&device);
    posing
}

#[test]
fn a_stolen_device_cannot_replace_the_sign_in_identity() {
    everywhere(|place| {
        let stolen = Paired::new(place);
        let own = *stolen.qr.pairing_id();
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        let genuine = place.log_in(old).unwrap().finished.identity.unwrap();
        let upload = |identity: Vec<u8>| {
            let body = encode(&SignInIdentityRequest {
                identity: serde_bytes::ByteBuf::from(identity),
                recovery: None,
            });
            stolen.signed(SyncMethod::Post, UPLOAD, body)
        };
        let mut broken = genuine.to_vec();
        *broken.last_mut().unwrap() ^= 1;
        assert_eq!(upload(naming(&genuine, own)), 409);
        assert_ne!(upload(broken), 204);
        assert_eq!(upload(genuine.to_vec()), 204);
        let kept = place.log_in(old).unwrap().finished.identity.unwrap();
        assert_eq!(kept, genuine);
        let device = HEXLOWER.encode(&own);
        place.remove(&place.phone, &device).unwrap();
        assert!(!place.is_active(&device));
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn a_device_already_posing_as_the_sign_in_identity_is_removed() {
    everywhere(|place| {
        let stolen = Paired::new(place);
        let own = *stolen.qr.pairing_id();
        let old = std::str::from_utf8(MASTER_PASSWORD).unwrap();
        let genuine = place.log_in(old).unwrap().finished.identity.unwrap();
        place.store_identity(naming(&genuine, own));
        let device = HEXLOWER.encode(&own);
        place.remove(&place.phone, &device).unwrap();
        assert!(!place.is_active(&device));
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn a_stolen_device_that_names_itself_with_new_keys_is_removed() {
    everywhere(|place| {
        let (stolen, _) = place.paired();
        let device = place.rotates_and_names(&stolen, None);
        let device = HEXLOWER.encode(&device.0);
        assert!(place.is_active(&device));
        place.remove(&place.phone, &device).unwrap();
        assert!(!place.is_active(&device));
        place.fresh_sign_in().unwrap();
    });
}

#[test]
fn a_stolen_device_that_names_the_phone_cannot_stop_its_removal() {
    everywhere(|place| {
        let (stolen, _) = place.paired();
        place.phone.store.lock();
        let phone = place.opened(&place.phone).device_id();
        place
            .phone
            .store
            .unlock(place.credential(MASTER_PASSWORD))
            .unwrap();
        let device = place.rotates_and_names(&stolen, Some(phone));
        let device = HEXLOWER.encode(&device.0);
        place.remove(&place.phone, &device).unwrap();
        assert!(!place.is_active(&device));
        place.item(&place.phone, "after");
        assert_eq!(place.titles(&place.fresh_sign_in().unwrap()), ["after"]);
    });
}
