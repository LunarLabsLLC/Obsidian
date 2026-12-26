use obsidian_sync::auth::SignInIdentityRequest;

use super::super::check::Paired;
use super::*;

const UPLOAD: &str = "/v1/sign-in";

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
