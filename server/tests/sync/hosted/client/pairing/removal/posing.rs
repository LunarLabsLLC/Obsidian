use obsidian_crypto::encrypt;
use obsidian_sync::auth::SignInIdentityRequest;
use obsidian_sync::{EpochRotation, EpochWriteRequest, RequestProof};
use obsidian_vault::{Rotation, RotationPassword, WrapContext};
use serde_bytes::ByteArray;

use super::super::check::Paired;
use super::*;

const UPLOAD: &str = "/v1/sign-in";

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
    fn rotates_and_names(&self, stolen: &Phone, named: Option<DeviceId>) -> DeviceId {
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

fn naming(identity: &[u8], device: [u8; 16]) -> Vec<u8> {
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
        place.h.rt.block_on(async {
            sqlx::query("UPDATE accounts SET sign_in_identity = $1 WHERE sign_in_identity = $2")
                .bind(naming(&genuine, own))
                .bind(genuine.to_vec())
                .execute(&place.h.server.state.db)
                .await
                .unwrap()
        });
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
