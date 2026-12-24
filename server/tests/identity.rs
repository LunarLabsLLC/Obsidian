use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use obsidian_crypto::{SigningKey, SymmetricKey, random_bytes};
use obsidian_server::auth::hosted::token::{
    Act, CLOCK_SKEW_SECS, CONFIRM_SIGN_IN_AGE_SECS, HOSTED_IDENTITY_KIND, HOSTED_IDENTITY_LABEL,
    HOSTED_IDENTITY_VERSION, IdentityBody, MAX_LIFETIME_SECS, TrustedKeys, key_id,
};
use obsidian_sync::cbor::encode;
use serde_bytes::ByteArray;
use serde_json::{Value, json};

const AUDIENCE: &str = "https://vault.example.com";
const NOW: u64 = 1_790_000_000;
const KEYS: [(&str, u8); 3] = [("current", 0x31), ("next", 0x32), ("untrusted", 0x33)];
const SUB: [u8; 16] = [
    0x0b, 0x7e, 0x15, 0x4c, 0x2d, 0x9a, 0x4f, 0x31, 0x8c, 0x66, 0x5a, 0x1f, 0xe0, 0x42, 0x97, 0xd3,
];

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../spec/vectors/identity/hosted-token.json")
}

fn key(name: &str) -> SigningKey {
    let (_, seed) = KEYS.into_iter().find(|(known, _)| *known == name).unwrap();
    SigningKey::from_seed(SymmetricKey::from_bytes([seed; 32]))
}

fn claims(signer: &str, act: &str) -> IdentityBody {
    IdentityBody {
        v: HOSTED_IDENTITY_VERSION,
        act: act.to_owned(),
        aud: AUDIENCE.to_owned(),
        exp: NOW + 115,
        iat: NOW - 5,
        jti: ByteArray::new([0xa7; 16]),
        kid: ByteArray::new(key_id(&key(signer).verifying_key())),
        mfa: true,
        sub: ByteArray::new(SUB),
        kind: HOSTED_IDENTITY_KIND.to_owned(),
        auth_time: NOW - 60,
    }
}

fn signature(signer: &str, label: &str, body: &[u8]) -> [u8; 64] {
    key(signer)
        .sign(&[label.as_bytes(), body].concat())
        .to_bytes()
}

fn joined(body: &[u8], signature: &[u8]) -> String {
    format!(
        "{}.{}",
        BASE64URL_NOPAD.encode(body),
        BASE64URL_NOPAD.encode(signature)
    )
}

fn token(signer: &str, body: &[u8]) -> String {
    joined(body, &signature(signer, HOSTED_IDENTITY_LABEL, body))
}

fn replaced(body: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at: Vec<usize> = (0..=body.len() - from.len())
        .filter(|at| body[*at..].starts_with(from))
        .collect();
    assert_eq!(at.len(), 1);
    [&body[..at[0]], to, &body[at[0] + from.len()..]].concat()
}

fn valid(name: &str, signer: &str, now: u64, claims: &IdentityBody) -> Value {
    let body = encode(claims);
    json!({
        "name": name,
        "key": signer,
        "now": now,
        "claims": {
            "v": claims.v,
            "act": claims.act,
            "aud": claims.aud,
            "exp": claims.exp,
            "iat": claims.iat,
            "jti_hex": HEXLOWER.encode(&*claims.jti),
            "kid_hex": HEXLOWER.encode(&*claims.kid),
            "mfa": claims.mfa,
            "sub_hex": HEXLOWER.encode(&*claims.sub),
            "kind": claims.kind,
            "auth_time": claims.auth_time,
        },
        "body_hex": HEXLOWER.encode(&body),
        "signature_hex": HEXLOWER.encode(&signature(signer, HOSTED_IDENTITY_LABEL, &body)),
        "token": token(signer, &body),
    })
}

fn valid_cases() -> Vec<Value> {
    let enter = claims("current", "enter");
    let confirm = claims("current", "confirm");
    vec![
        valid("sign in", "current", NOW, &enter),
        valid("confirm a change", "current", NOW, &confirm),
        valid(
            "sign in without a second factor",
            "current",
            NOW,
            &IdentityBody {
                mfa: false,
                ..enter.clone()
            },
        ),
        valid(
            "sign in signed by the next key",
            "next",
            NOW,
            &claims("next", "enter"),
        ),
        valid(
            "sign in long after the person signed in",
            "current",
            NOW,
            &IdentityBody {
                auth_time: NOW - 86_400,
                ..enter.clone()
            },
        ),
        valid(
            "longest lifetime, issued by a clock that is ahead",
            "current",
            NOW,
            &IdentityBody {
                iat: NOW + CLOCK_SKEW_SECS,
                exp: NOW + CLOCK_SKEW_SECS + MAX_LIFETIME_SECS,
                ..enter.clone()
            },
        ),
        valid(
            "last accepted second",
            "current",
            enter.exp + CLOCK_SKEW_SECS,
            &enter,
        ),
        valid(
            "confirm with the oldest accepted sign-in",
            "current",
            NOW,
            &IdentityBody {
                auth_time: NOW - CONFIRM_SIGN_IN_AGE_SECS,
                ..confirm
            },
        ),
    ]
}

fn refused_cases() -> Vec<Value> {
    let enter = claims("current", "enter");
    let body = encode(&enter);
    let good = signature("current", HOSTED_IDENTITY_LABEL, &body);
    let case =
        |name: &str, now: u64, token: String| json!({"name": name, "now": now, "token": token});
    let signed =
        |name: &str, claims: IdentityBody| case(name, NOW, token("current", &encode(&claims)));
    let raw = |name: &str, body: &[u8]| case(name, NOW, token("current", body));
    let mut upper_s = good;
    upper_s[63] |= 0xe0;
    let without_mfa = replaced(&body, b"\x63mfa\xf5", b"");
    vec![
        case(
            "signed with another label",
            NOW,
            joined(
                &body,
                &signature("current", "obsidian/v1/request-proof", &body),
            ),
        ),
        case(
            "signed without a label",
            NOW,
            joined(&body, &signature("current", "", &body)),
        ),
        case(
            "unknown key",
            NOW,
            token("untrusted", &encode(&claims("untrusted", "enter"))),
        ),
        case(
            "trusted key id, signed by an unknown key",
            NOW,
            token("untrusted", &body),
        ),
        case(
            "key id of the other trusted key",
            NOW,
            token("current", &encode(&claims("next", "enter"))),
        ),
        case(
            "second factor changed after signing",
            NOW,
            joined(&replaced(&body, b"\x63mfa\xf5", b"\x63mfa\xf4"), &good),
        ),
        case("signature out of range", NOW, joined(&body, &upper_s)),
        case("signature cut short", NOW, joined(&body, &good[..63])),
        signed(
            "another audience",
            IdentityBody {
                aud: "https://other.example.com".to_owned(),
                ..enter.clone()
            },
        ),
        signed(
            "audience with a trailing slash",
            IdentityBody {
                aud: format!("{AUDIENCE}/"),
                ..enter.clone()
            },
        ),
        signed(
            "unknown act",
            IdentityBody {
                act: "delete".to_owned(),
                ..enter.clone()
            },
        ),
        signed(
            "unknown kind",
            IdentityBody {
                kind: "obsidian-session".to_owned(),
                ..enter.clone()
            },
        ),
        signed(
            "unknown version",
            IdentityBody {
                v: 2,
                ..enter.clone()
            },
        ),
        signed(
            "lifetime above five minutes",
            IdentityBody {
                exp: enter.iat + MAX_LIFETIME_SECS + 1,
                ..enter.clone()
            },
        ),
        signed(
            "expires when it is issued",
            IdentityBody {
                exp: enter.iat,
                ..enter.clone()
            },
        ),
        signed(
            "issued too far in the future",
            IdentityBody {
                iat: NOW + CLOCK_SKEW_SECS + 1,
                exp: NOW + CLOCK_SKEW_SECS + 121,
                ..enter.clone()
            },
        ),
        signed(
            "signed in after it was issued",
            IdentityBody {
                auth_time: enter.iat + 1,
                ..enter.clone()
            },
        ),
        signed(
            "confirm with a sign-in older than ten minutes",
            IdentityBody {
                auth_time: NOW - CONFIRM_SIGN_IN_AGE_SECS - 1,
                ..claims("current", "confirm")
            },
        ),
        case(
            "expired",
            enter.exp + CLOCK_SKEW_SECS + 1,
            token("current", &body),
        ),
        raw(
            "number not in its shortest form",
            &replaced(&body, b"\x61v\x01", b"\x61v\x18\x01"),
        ),
        raw(
            "account reference as text",
            &replaced(
                &body,
                &[b"\x63sub\x50".as_slice(), &SUB].concat(),
                b"\x63sub\x78\x240b7e154c-2d9a-4f31-8c66-5a1fe04297d3",
            ),
        ),
        raw(
            "missing second factor claim",
            &[&[without_mfa[0] - 1], &without_mfa[1..]].concat(),
        ),
        raw(
            "unknown claim",
            &[&[body[0] + 1], &body[1..], b"\x6azzzzzzzzzz\x00"].concat(),
        ),
        raw("bytes after the claims", &[&body[..], &[0]].concat()),
        case(
            "padded base64url",
            NOW,
            format!("{}==", token("current", &body)),
        ),
        case("no signature", NOW, BASE64URL_NOPAD.encode(&body)),
        case(
            "three parts",
            NOW,
            format!(
                "{}.{}",
                BASE64URL_NOPAD.encode(b"{}"),
                token("current", &body)
            ),
        ),
    ]
}

fn render() -> Value {
    let keys: serde_json::Map<String, Value> = KEYS
        .into_iter()
        .map(|(name, seed)| {
            let public = key(name).verifying_key();
            let value = json!({
                "seed_hex": HEXLOWER.encode(&[seed; 32]),
                "public_hex": HEXLOWER.encode(&public.to_bytes()),
                "kid_hex": HEXLOWER.encode(&key_id(&public)),
            });
            (name.to_owned(), value)
        })
        .collect();
    json!({
        "label": HOSTED_IDENTITY_LABEL,
        "audience": AUDIENCE,
        "keys": keys,
        "trusted": ["current", "next"],
        "valid": valid_cases(),
        "refused": refused_cases(),
    })
}

fn trusted() -> TrustedKeys {
    let line = |name: &str| HEXLOWER.encode(&key(name).verifying_key().to_bytes());
    TrustedKeys::parse(&format!("{}\n{}\n", line("current"), line("next"))).unwrap()
}

#[test]
#[ignore]
fn write_vectors() {
    let mut rendered = serde_json::to_string_pretty(&render()).unwrap();
    rendered.push('\n');
    fs::write(path(), rendered).unwrap();
}

#[test]
fn hosted_token_vectors_match_and_verify() {
    let vectors: Value = serde_json::from_str(&fs::read_to_string(path()).unwrap()).unwrap();
    assert_eq!(render(), vectors);
    let trusted = trusted();
    let verify = |case: &Value| {
        trusted.verify(
            case["token"].as_str().unwrap(),
            AUDIENCE,
            case["now"].as_u64().unwrap(),
        )
    };
    for case in vectors["valid"].as_array().unwrap() {
        let identity = verify(case).unwrap_or_else(|| panic!("{}", case["name"]));
        assert_eq!(identity.sub, SUB);
        assert_eq!(identity.jti, [0xa7; 16]);
        assert_eq!(Some(identity.mfa), case["claims"]["mfa"].as_bool());
        let act = match case["claims"]["act"].as_str().unwrap() {
            "enter" => Act::Enter,
            _ => Act::Confirm,
        };
        assert_eq!(identity.act, act);
        let exp = case["claims"]["exp"].as_u64().unwrap();
        assert_eq!(identity.unusable_from(), exp + CLOCK_SKEW_SECS + 1);
        assert!(!identity.current(identity.unusable_from()));
    }
    for case in vectors["refused"].as_array().unwrap() {
        assert!(verify(case).is_none(), "{}", case["name"]);
    }
}

#[test]
fn a_key_file_holds_one_or_two_different_keys_that_only_its_owner_can_change() {
    let line = |name: &str| HEXLOWER.encode(&key(name).verifying_key().to_bytes());
    let (current, next, third) = (line("current"), line("next"), line("untrusted"));
    for text in [current.clone(), format!("\n{current}\r\n{next}\n")] {
        assert!(TrustedKeys::parse(&text).is_some());
    }
    for text in [
        String::new(),
        "\n".to_owned(),
        current.to_uppercase(),
        current[..62].to_owned(),
        format!("{current} {next}"),
        format!("{current}\n{current}"),
        format!("{current}\n{next}\n{third}"),
        format!("{current}\nnot a key"),
        format!("02{}", "00".repeat(31)),
    ] {
        assert!(TrustedKeys::parse(&text).is_none(), "{text}");
    }

    let suffix = HEXLOWER.encode(&random_bytes::<8>().unwrap());
    let file = std::env::temp_dir().join(format!("obsidian-hosted-keys-{suffix}"));
    assert!(TrustedKeys::load(&file).is_err());
    fs::write(&file, &current).unwrap();
    for (mode, accepted) in [(0o600, true), (0o644, true), (0o664, false), (0o646, false)] {
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(TrustedKeys::load(&file).is_ok(), accepted, "{mode:o}");
    }
    fs::remove_file(&file).unwrap();
}
