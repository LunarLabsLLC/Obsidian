use ciborium::Value;
use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_passkey::{
    AAGUID, ClientData, Passkey, PasskeyError, Registration, SignIn, UserCheck, register,
};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use static_assertions::assert_not_impl_any;

assert_not_impl_any!(Passkey<'static>: std::fmt::Debug, Clone);

const RP: &str = "example.com";
const HASH: [u8; 32] = [7; 32];
const PRESENT: u8 = 0x01;
const VERIFIED: u8 = 0x04;
const ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const ATTESTED: u8 = 0x40;

fn registration() -> Registration<'static> {
    Registration {
        rp_id: RP,
        client_data: ClientData::Hash(&HASH),
        user_handle: b"handle",
        username: "mara",
        algorithms: &[-7],
        exclude: &[],
        user: UserCheck::Present,
        verification_required: false,
    }
}

fn sign_in() -> SignIn<'static> {
    SignIn {
        rp_id: RP,
        client_data: ClientData::Hash(&HASH),
        allow: &[],
        user: UserCheck::Present,
        verification_required: false,
    }
}

fn stored() -> Item {
    register(&registration(), |_| false).unwrap().0
}

fn member(map: &Value, key: Value) -> &Value {
    let found = map.as_map().unwrap().iter().find(|(name, _)| *name == key);
    &found.unwrap().1
}

fn attested_point(attestation: &[u8], credential_id: &[u8]) -> Vec<u8> {
    let object: Value = ciborium::from_reader(attestation).unwrap();
    assert_eq!(*member(&object, "fmt".into()), "none".into());
    assert_eq!(*member(&object, "attStmt".into()), Value::Map(Vec::new()));
    let data = member(&object, "authData".into()).as_bytes().unwrap();
    assert_eq!(
        data[..32],
        *ring::digest::digest(&ring::digest::SHA256, RP.as_bytes()).as_ref()
    );
    assert_eq!(data[33..37], [0; 4]);
    assert_eq!(data[37..53], AAGUID);
    let length = usize::from(u16::from_be_bytes([data[53], data[54]]));
    assert_eq!(data[55..55 + length], *credential_id);
    let key: Value = ciborium::from_reader(&data[55 + length..]).unwrap();
    assert_eq!(*member(&key, 1.into()), 2.into());
    assert_eq!(*member(&key, 3.into()), (-7).into());
    assert_eq!(*member(&key, (-1).into()), 1.into());
    let mut point = vec![4];
    point.extend(member(&key, (-2).into()).as_bytes().unwrap());
    point.extend(member(&key, (-3).into()).as_bytes().unwrap());
    point
}

#[test]
fn another_library_verifies_fresh_keys() {
    let (item, created) = register(&registration(), |_| false).unwrap();
    let (other_item, other) = register(&registration(), |_| false).unwrap();
    assert_ne!(created.credential_id, other.credential_id);
    let point = attested_point(&created.attestation_object, &created.credential_id);
    assert!(created.public_key_der.ends_with(&point));
    let assertion = Passkey::read(&item)
        .unwrap()
        .sign_in(&sign_in(), false)
        .unwrap();
    assert_eq!(assertion.credential_id, created.credential_id);
    assert_eq!(assertion.user_handle, b"handle");
    let mut message = assertion.authenticator_data.clone();
    message.extend(HASH);
    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point);
    key.verify(&message, &assertion.signature).unwrap();
    message[32] ^= VERIFIED;
    assert!(key.verify(&message, &assertion.signature).is_err());
    message[32] ^= VERIFIED;
    let wrong = Passkey::read(&other_item)
        .unwrap()
        .sign_in(&sign_in(), false)
        .unwrap();
    assert!(key.verify(&message, &wrong.signature).is_err());
}

#[test]
fn flags_say_only_what_the_caller_stated() {
    for (user, expected) in [
        (UserCheck::Present, PRESENT),
        (UserCheck::Verified, PRESENT | VERIFIED),
    ] {
        let (item, created) = register(
            &Registration {
                user,
                ..registration()
            },
            |_| false,
        )
        .unwrap();
        assert_eq!(
            created.authenticator_data[32],
            expected | ELIGIBLE | ATTESTED
        );
        for (backed_up, backup) in [(false, 0), (true, BACKED_UP)] {
            let request = SignIn { user, ..sign_in() };
            let assertion = Passkey::read(&item)
                .unwrap()
                .sign_in(&request, backed_up)
                .unwrap();
            assert_eq!(
                assertion.authenticator_data[32],
                expected | ELIGIBLE | backup
            );
            assert_eq!(assertion.authenticator_data[33..], [0; 4]);
        }
    }
}

#[test]
fn required_verification_is_refused_when_it_was_not_done() {
    let request = Registration {
        verification_required: true,
        ..registration()
    };
    assert_eq!(
        register(&request, |_| false).err(),
        Some(PasskeyError::VerificationRequired)
    );
    let request = SignIn {
        verification_required: true,
        ..sign_in()
    };
    assert_eq!(
        Passkey::read(&stored()).unwrap().sign_in(&request, false),
        Err(PasskeyError::VerificationRequired)
    );
}

#[test]
fn registration_refuses_what_it_cannot_serve() {
    let refused = |request: Registration<'_>| register(&request, |id| id == b"held").err();
    assert_eq!(
        refused(Registration {
            algorithms: &[-8, -257],
            ..registration()
        }),
        Some(PasskeyError::UnsupportedAlgorithm)
    );
    let exclude = [b"other".to_vec(), b"held".to_vec()];
    assert_eq!(
        refused(Registration {
            exclude: &exclude,
            ..registration()
        }),
        Some(PasskeyError::Excluded)
    );
    assert_eq!(
        refused(Registration {
            exclude: &exclude[..1],
            algorithms: &[],
            ..registration()
        }),
        None
    );
    for user_handle in [&[][..], &[1; 65]] {
        assert_eq!(
            refused(Registration {
                user_handle,
                ..registration()
            }),
            Some(PasskeyError::InvalidRequest)
        );
    }
    let client_data = ClientData::AndroidApp {
        challenge: &[],
        certificate_sha256: &HASH,
    };
    assert_eq!(
        refused(Registration {
            client_data,
            ..registration()
        }),
        Some(PasskeyError::InvalidRequest)
    );
}

#[test]
fn a_passkey_answers_only_its_own_site_and_the_allowed_list() {
    let item = stored();
    let passkey = Passkey::read(&item).unwrap();
    let own = [b"other".to_vec(), passkey.credential_id().to_vec()];
    let sign = |rp_id, allow| {
        let request = SignIn {
            rp_id,
            allow,
            ..sign_in()
        };
        passkey.sign_in(&request, false).map(|_| ())
    };
    assert_eq!(sign(RP, &own), Ok(()));
    assert_eq!(sign(RP, &own[..1]), Err(PasskeyError::NotAllowed));
    assert_eq!(sign("example.org", &[]), Err(PasskeyError::NotAllowed));
    assert_eq!(
        sign("login.example.com", &[]),
        Err(PasskeyError::NotAllowed)
    );
}

#[test]
fn a_top_origin_must_be_a_web_origin() {
    let with_top = |top_origin| {
        let client_data = ClientData::Web {
            challenge: &HASH,
            origin: "https://example.com",
            registrable_domain: None,
            top_origin: Some(top_origin),
        };
        register(
            &Registration {
                client_data,
                ..registration()
            },
            |_| false,
        )
        .err()
    };
    assert_eq!(with_top("https://shop.example.net"), None);
    for top_origin in [r#"https://a.net","x":""#, "http://shop.example.net", ""] {
        assert_eq!(with_top(top_origin), Some(PasskeyError::OriginNotAllowed));
    }
}

#[test]
fn a_hostile_username_is_cleaned_or_left_out() {
    let named = |username| {
        let request = Registration {
            username,
            ..registration()
        };
        let (item, _) = register(&request, |_| false).unwrap();
        Item::from_cbor(&item.to_cbor().unwrap()).unwrap();
        Passkey::read(&item).unwrap().username().map(str::to_owned)
    };
    assert_eq!(
        named(" mara\u{202e}\n@example.com ").as_deref(),
        Some("mara@example.com")
    );
    assert_eq!(named("\u{200b}\0 "), None);
    assert_eq!(named(&"é".repeat(400)), Some("é".repeat(128)));
}

#[test]
fn damaged_items_are_skipped_or_refused_without_a_panic() {
    assert!(Passkey::read(&Item::new(ItemKind::Login, "Example").unwrap()).is_none());
    for (name, value) in [
        ("relying-party", "Example.com"),
        ("credential-id", "!"),
        ("user-handle", "!"),
    ] {
        let mut item = stored();
        item.field_mut(name).unwrap().set_text(value).unwrap();
        assert!(Passkey::read(&item).is_none(), "{name}");
    }
    let donor = stored();
    let key = donor.field("private-key").unwrap().as_text().unwrap();
    for value in ["!", "AAAA", &key[..key.len() - 8]] {
        let mut item = stored();
        item.field_mut("private-key")
            .unwrap()
            .set_text(value)
            .unwrap();
        let outcome = Passkey::read(&item).unwrap().sign_in(&sign_in(), false);
        assert_eq!(outcome, Err(PasskeyError::Damaged));
    }
    let mut item = stored();
    let fields = item.take_fields();
    item.set_fields(
        fields
            .into_iter()
            .filter(|field| field.name() != "private-key")
            .chain([Field::boolean("private-key", true).unwrap()])
            .collect(),
    )
    .unwrap();
    assert_eq!(
        *item.field("private-key").unwrap().kind(),
        FieldKind::Boolean
    );
    assert_eq!(
        Passkey::read(&item).unwrap().sign_in(&sign_in(), false),
        Err(PasskeyError::Damaged)
    );
}
