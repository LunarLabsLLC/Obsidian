use obsidian_model::{FieldKind, Item, ItemKind, Template};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::authenticator::{CREDENTIAL_ID_LEN, register_with};
use crate::key::PrivateKey;
use crate::{ClientData, Passkey, PasskeyError, Registration, SignIn, UserCheck};

const SCALAR: [u8; 32] = [0x5a; 32];
const CREDENTIAL_ID: [u8; CREDENTIAL_ID_LEN] = [0xc1; CREDENTIAL_ID_LEN];
const USER_HANDLE: &[u8] = b"user-0001";
const CERTIFICATE: [u8; 32] = [0xce; 32];
const CREATE_CHALLENGE: [u8; 32] = [0x11; 32];
const GET_CHALLENGE: [u8; 32] = [0x22; 32];

#[derive(Deserialize)]
struct OriginCase {
    origin: String,
    registrable_domain: Option<String>,
    rp_id: String,
    allowed: bool,
}

fn path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spec/vectors/passkey/webauthn.json")
}

fn load() -> Value {
    serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap()
}

fn web<'a>(challenge: &'a [u8], top_origin: Option<&'a str>) -> ClientData<'a> {
    ClientData::Web {
        challenge,
        origin: "https://login.example.com:8443",
        registrable_domain: Some("example.com"),
        top_origin,
    }
}

fn android(challenge: &[u8]) -> ClientData<'_> {
    ClientData::AndroidApp {
        challenge,
        certificate_sha256: &CERTIFICATE,
    }
}

fn ceremonies() -> Vec<Value> {
    let cases = [
        (
            "web, verified",
            web(&CREATE_CHALLENGE, None),
            web(&GET_CHALLENGE, None),
            UserCheck::Verified,
            true,
        ),
        (
            "cross-origin web frame, present only",
            web(&CREATE_CHALLENGE, Some("https://shop.example.net")),
            web(&GET_CHALLENGE, Some("https://shop.example.net")),
            UserCheck::Present,
            false,
        ),
        (
            "android app, verified",
            android(&CREATE_CHALLENGE),
            android(&GET_CHALLENGE),
            UserCheck::Verified,
            false,
        ),
    ];
    cases
        .into_iter()
        .map(|(name, create, get, user, backed_up)| {
            let (item, created) = register_with(
                &Registration {
                    rp_id: "example.com",
                    client_data: create,
                    user_handle: USER_HANDLE,
                    username: "mara@example.com",
                    algorithms: &[-257, -7],
                    exclude: &[],
                    user,
                    verification_required: user == UserCheck::Verified,
                },
                |_| false,
                || Ok((CREDENTIAL_ID, PrivateKey::from_scalar(&SCALAR))),
            )
            .unwrap();
            let assertion = Passkey::read(&item)
                .unwrap()
                .sign_in(
                    &SignIn {
                        rp_id: "example.com",
                        client_data: get,
                        allow: &[CREDENTIAL_ID.to_vec()],
                        user,
                        verification_required: user == UserCheck::Verified,
                    },
                    backed_up,
                )
                .unwrap();
            json!({
                "name": name,
                "user_verified": user == UserCheck::Verified,
                "backed_up": backed_up,
                "item_hex": hex::encode(item.to_cbor().unwrap().as_slice()),
                "registration": {
                    "client_data_json": created.client_data_json,
                    "attestation_object_hex": hex::encode(created.attestation_object),
                    "authenticator_data_hex": hex::encode(created.authenticator_data),
                    "public_key_der_hex": hex::encode(created.public_key_der),
                },
                "assertion": {
                    "client_data_json": assertion.client_data_json,
                    "authenticator_data_hex": hex::encode(assertion.authenticator_data),
                    "signature_hex": hex::encode(assertion.signature),
                },
            })
        })
        .collect()
}

#[test]
fn ceremonies_match_the_vectors() {
    assert_eq!(load()["ceremonies"], Value::Array(ceremonies()));
}

#[test]
fn origins_match_the_vectors() {
    let cases: Vec<OriginCase> = serde_json::from_value(load()["origins"].clone()).unwrap();
    assert!(cases.iter().any(|case| case.allowed) && cases.iter().any(|case| !case.allowed));
    for case in cases {
        let client_data = ClientData::Web {
            challenge: &CREATE_CHALLENGE,
            origin: &case.origin,
            registrable_domain: case.registrable_domain.as_deref(),
            top_origin: None,
        };
        let outcome = register_with(
            &Registration {
                rp_id: &case.rp_id,
                client_data,
                user_handle: USER_HANDLE,
                username: "",
                algorithms: &[],
                exclude: &[],
                user: UserCheck::Present,
                verification_required: false,
            },
            |_| false,
            || Ok((CREDENTIAL_ID, PrivateKey::from_scalar(&SCALAR))),
        )
        .map(|_| ());
        let named = format!("{} for {}", case.rp_id, case.origin);
        match outcome {
            Ok(()) => assert!(case.allowed, "{named}"),
            Err(PasskeyError::OriginNotAllowed | PasskeyError::InvalidRequest) => {
                assert!(!case.allowed, "{named}")
            }
            Err(error) => panic!("{named}: {error}"),
        }
    }
}

#[test]
fn the_stored_item_fits_the_built_in_template() {
    let bytes = hex::decode(load()["ceremonies"][0]["item_hex"].as_str().unwrap()).unwrap();
    let item = Item::from_cbor(&bytes).unwrap();
    Template::builtin(&ItemKind::Passkey)
        .unwrap()
        .check(&item)
        .unwrap();
    for concealed in ["private-key", "user-handle"] {
        assert_eq!(*item.field(concealed).unwrap().kind(), FieldKind::Hidden);
    }
}

#[test]
#[ignore]
fn write_vectors() {
    let origin = |origin: &str, registrable: Option<&str>, rp_id: &str, allowed: bool| json!({"origin": origin, "registrable_domain": registrable, "rp_id": rp_id, "allowed": allowed});
    let example = Some("example.com");
    let vectors = json!({
        "description": "WebAuthn registrations and assertions made with a fixed P-256 key and credential id. Signatures are deterministic (RFC 6979). The origin cases pair a page origin and its registrable domain with a relying party id.",
        "rp_id": "example.com",
        "private_key_scalar_hex": hex::encode(SCALAR),
        "credential_id_hex": hex::encode(CREDENTIAL_ID),
        "user_handle_hex": hex::encode(USER_HANDLE),
        "create_challenge_hex": hex::encode(CREATE_CHALLENGE),
        "get_challenge_hex": hex::encode(GET_CHALLENGE),
        "android_certificate_sha256_hex": hex::encode(CERTIFICATE),
        "aaguid_hex": hex::encode(crate::AAGUID),
        "ceremonies": ceremonies(),
        "origins": [
            origin("https://example.com", example, "example.com", true),
            origin("https://login.example.com", example, "example.com", true),
            origin("https://a.login.example.com:8443", example, "login.example.com", true),
            origin("https://login.example.com", None, "login.example.com", true),
            origin("http://localhost:3000", None, "localhost", true),
            origin("https://mara.github.io", Some("mara.github.io"), "mara.github.io", true),
            origin("https://login.example.com", None, "example.com", false),
            origin("https://example.com", example, "login.example.com", false),
            origin("https://example.com", example, "com", false),
            origin("https://shop.example.co.uk", Some("example.co.uk"), "co.uk", false),
            origin("https://mara.github.io", Some("mara.github.io"), "github.io", false),
            origin("https://notexample.com", Some("notexample.com"), "example.com", false),
            origin("https://example.com.evil.net", Some("evil.net"), "example.com", false),
            origin("http://example.com", example, "example.com", false),
            origin("https://192.0.2.1", None, "192.0.2.1", false),
            origin("https://example.com", example, "EXAMPLE.com", false),
            origin("https://example.com/", example, "example.com", false),
            origin("https://example.com:0443", example, "example.com", false),
            origin("https://evil.net@example.com", example, "example.com", false),
            origin("https://example.com.", example, "example.com", false),
            origin("chrome-extension://example.com", example, "example.com", false),
            origin("null", None, "example.com", false),
            origin("https://example.com", example, "", false),
        ],
    });
    std::fs::create_dir_all(path().parent().unwrap()).unwrap();
    std::fs::write(
        path(),
        serde_json::to_string_pretty(&vectors).unwrap() + "\n",
    )
    .unwrap();
}
