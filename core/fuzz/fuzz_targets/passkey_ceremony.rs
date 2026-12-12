#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_model::Item;
use obsidian_passkey::{ClientData, Passkey, Registration, SignIn, UserCheck, register};

fuzz_target!(|data: &[u8]| {
    if let Ok(item) = Item::from_cbor(data)
        && let Some(passkey) = Passkey::read(&item)
    {
        let request = SignIn {
            rp_id: passkey.rp_id(),
            client_data: ClientData::Hash(&[0; 32]),
            allow: &[],
            user: UserCheck::Present,
            verification_required: false,
        };
        let _ = passkey.sign_in(&request, false);
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut parts = text.splitn(5, '\n');
    let (Some(rp_id), Some(origin), Some(registrable), Some(top_origin), Some(username)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return;
    };
    let request = Registration {
        rp_id,
        client_data: ClientData::Web {
            challenge: data,
            origin,
            registrable_domain: (!registrable.is_empty()).then_some(registrable),
            top_origin: (!top_origin.is_empty()).then_some(top_origin),
        },
        user_handle: &[1],
        username,
        algorithms: &[],
        exclude: &[],
        user: UserCheck::Present,
        verification_required: false,
    };
    if let Ok((item, created)) = register(&request, |_| false) {
        let json = created.client_data_json.expect("web client data has JSON");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("client data is JSON");
        assert_eq!(parsed["origin"], origin);
        assert_eq!(parsed["type"], "webauthn.create");
        assert_eq!(parsed["crossOrigin"], !top_origin.is_empty());
        let host = origin
            .split_once("://")
            .expect("an accepted origin has a scheme")
            .1;
        let host = host.split(':').next().unwrap_or(host);
        assert!(host == rp_id || host.ends_with(&format!(".{rp_id}")));
        let stored = Item::from_cbor(&item.to_cbor().expect("a new passkey encodes"))
            .expect("a new passkey decodes");
        assert_eq!(
            Passkey::read(&stored).expect("a new passkey reads").rp_id(),
            rp_id
        );
    }
});
