use obsidian_crypto::{CryptoError, Nonce, sha256};
use obsidian_model::{AttachmentId, Field, FieldKind, Item, ItemId, ItemKind};
use serde_json::Value;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::link::aad;
use super::*;
use crate::cbor::encode;
use crate::{Attachment, VaultError};

static_assertions::assert_not_impl_any!(ShareLink: std::fmt::Debug, Clone);
static_assertions::assert_not_impl_any!(ShareKey: std::fmt::Debug, Clone);
static_assertions::assert_not_impl_any!(ShareContent: std::fmt::Debug, Clone);

const PASSCODE: &str = "acorn-bramble-cafe-river";
const DECRYPT: VaultError = VaultError::Crypto(CryptoError::Decrypt);

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../../../spec/vectors/vault/share-link.json"
    ))
    .unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn text(content: &str) -> ShareContent {
    ShareContent::text(Some("Holiday flat"), content).unwrap()
}

fn shown(content: ShareContent) -> String {
    match content {
        ShareContent::Text { text, .. } => text.to_string(),
        ShareContent::Item { .. } => panic!("not a text"),
    }
}

fn card() -> Item {
    let mut item = Item::new(ItemKind::Card, "Travel card").unwrap();
    for field in [
        Field::text("cardholder", FieldKind::Text, "Ada Sample").unwrap(),
        Field::text("number", FieldKind::Hidden, "0000 0000 0000 0000").unwrap(),
        Field::text("pin", FieldKind::Hidden, "0000").unwrap(),
    ] {
        item.push(field).unwrap();
    }
    item
}

fn file(size: u64) -> Attachment {
    Attachment::new(
        AttachmentId(obsidian_crypto::random_bytes().unwrap()),
        "scan.pdf",
        size,
        [7; 32],
        0,
    )
    .unwrap()
}

#[test]
fn keys_tokens_and_the_address_match_the_shared_vectors() {
    let vectors = vectors();
    assert_eq!(vectors["label"], SHARE_LINK_LABEL);
    let url = vectors["url"].as_str().unwrap();
    let (server, link) = ShareLink::parse(url).unwrap();
    assert_eq!(server, vectors["server"].as_str().unwrap());
    assert_eq!(link.url(server).as_str(), url);
    assert_eq!(link.id().0.to_vec(), bytes(&vectors["id_hex"]));
    assert_eq!(aad(link.id()), bytes(&vectors["aad_hex"]));
    assert_eq!(
        link.status_token().to_vec(),
        bytes(&vectors["status_token_hex"])
    );
    let open = link.unlock(None).unwrap();
    assert_eq!(
        open.open_token().to_vec(),
        bytes(&vectors["open_token_hex"])
    );
    let passcode = &vectors["passcode"];
    let protected = link.unlock(passcode["passcode"].as_str()).unwrap();
    assert_eq!(
        protected.open_token().to_vec(),
        bytes(&passcode["open_token_hex"])
    );
}

#[test]
fn sealed_copies_match_the_shared_vectors() {
    let vectors = vectors();
    let (_, link) = ShareLink::parse(vectors["url"].as_str().unwrap()).unwrap();
    let passcode = vectors["passcode"]["passcode"].as_str();
    for case in vectors["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let passcode = case["passcode"].as_bool().unwrap().then_some(passcode);
        let key = link.unlock(passcode.flatten()).unwrap();
        let sealed = bytes(&case["sealed_hex"]);
        let content = key.open(&sealed).unwrap();
        assert_eq!(
            content.to_cbor().unwrap().as_slice(),
            bytes(&case["content_hex"]),
            "{name}"
        );
        let nonce = Nonce::from_bytes(bytes(&case["nonce_hex"]).try_into().unwrap());
        assert_eq!(
            key.seal_with_nonce(&content, nonce).unwrap(),
            sealed,
            "{name}"
        );
    }
}

#[test]
fn damaged_and_foreign_copies_are_refused() {
    let vectors = vectors();
    let (_, link) = ShareLink::parse(vectors["url"].as_str().unwrap()).unwrap();
    let key = link.unlock(None).unwrap();
    let failures = vectors["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 12);
    for failure in failures {
        let expected = match failure["error"].as_str().unwrap() {
            "decrypt" => DECRYPT,
            "malformed" => VaultError::Malformed,
            "non-canonical" => VaultError::NonCanonical,
            "unsupported-version" => VaultError::UnsupportedVersion,
            "unsupported-suite" => VaultError::UnsupportedSuite,
            "invalid-field" => VaultError::InvalidField,
            other => panic!("{other}"),
        };
        assert_eq!(
            key.open(&bytes(&failure["sealed_hex"])).err(),
            Some(expected),
            "{}",
            failure["name"]
        );
    }
}

#[test]
fn a_sealed_copy_opens_only_with_its_link() {
    let link = ShareLink::generate().unwrap();
    let share = link.seal(None, &text("door code 4711")).unwrap();
    assert_eq!(share.id, link.id());
    assert!(!share.passcode);
    assert_eq!(share.status_hash, sha256(link.status_token().as_slice()));
    let key = link.unlock(None).unwrap();
    assert_eq!(share.open_hash, sha256(key.open_token().as_slice()));
    assert_ne!(share.status_hash, share.open_hash);
    assert_eq!(shown(key.open(&share.sealed).unwrap()), "door code 4711");

    let other = ShareLink::generate().unwrap();
    assert_eq!(
        other.unlock(None).unwrap().open(&share.sealed).err(),
        Some(DECRYPT)
    );
    let address = link.url("https://vault.example.org");
    let (path, fragment) = address.split_once('#').unwrap();
    let moved = path.replace(&link.id().to_string(), &other.id().to_string());
    let moved = format!("{moved}#{fragment}");
    let (_, moved) = ShareLink::parse(&moved).unwrap();
    assert_eq!(*moved.status_token(), *link.status_token());
    assert_eq!(
        moved.unlock(None).unwrap().open(&share.sealed).err(),
        Some(DECRYPT)
    );
}

#[test]
fn a_passcode_is_needed_on_top_of_the_link_key() {
    let link = ShareLink::generate().unwrap();
    let share = link.seal(Some(PASSCODE), &text("door code 4711")).unwrap();
    assert!(share.passcode);
    let key = link.unlock(Some(PASSCODE)).unwrap();
    assert_eq!(share.open_hash, sha256(key.open_token().as_slice()));
    assert!(key.open(&share.sealed).is_ok());
    for wrong in [None, Some("Acorn-bramble-cafe-river")] {
        let wrong = link.unlock(wrong).unwrap();
        assert_ne!(share.open_hash, sha256(wrong.open_token().as_slice()));
        assert_eq!(wrong.open(&share.sealed).err(), Some(DECRYPT));
    }
    let other = ShareLink::generate().unwrap().unlock(Some(PASSCODE));
    assert_eq!(other.unwrap().open(&share.sealed).err(), Some(DECRYPT));
}

#[test]
fn a_short_or_oversized_passcode_is_refused() {
    let link = ShareLink::generate().unwrap();
    for passcode in ["", "1234567", "éééé"] {
        assert_eq!(
            link.seal(Some(passcode), &text("x")).err(),
            Some(VaultError::WeakPassword),
            "{passcode}"
        );
    }
    let long = "a".repeat(crate::MAX_PASSWORD_LEN + 1);
    assert_eq!(
        link.seal(Some(&long), &text("x")).err(),
        Some(VaultError::TooLarge)
    );
}

#[test]
fn incomplete_and_mistyped_links_are_refused_before_any_request() {
    let link = ShareLink::generate().unwrap();
    let url = link.url("https://vault.example.org");
    let (address, _) = url.split_once('#').unwrap();
    for broken in [
        "",
        address,
        &format!("{address}#"),
        &url[..url.len() - 1],
        &format!("{}A", *url),
        &url.replace("/s/", "/x/"),
        &url.replace("/s/", "/s/A"),
    ] {
        assert_eq!(
            ShareLink::parse(broken).err(),
            Some(VaultError::Malformed),
            "{broken}"
        );
    }
}

#[test]
fn sealed_sizes_do_not_tell_small_items_apart() {
    let link = ShareLink::generate().unwrap();
    let size = |content: &ShareContent| link.seal(None, content).unwrap().sealed.len();
    let wifi = Item::new(ItemKind::Wifi, "Guest").unwrap();
    assert_eq!(
        size(&ShareContent::item(card(), Vec::new()).unwrap()),
        size(&ShareContent::item(wifi, Vec::new()).unwrap())
    );
}

#[test]
fn oversized_contents_and_messages_are_refused() {
    let files = |sizes: &[u64]| sizes.iter().map(|size| file(*size)).collect::<Vec<_>>();
    let full = 50 * 1024 * 1024;
    assert!(ShareContent::item(card(), files(&[full])).is_ok());
    assert_eq!(
        ShareContent::item(card(), files(&[full, 1])).err(),
        Some(VaultError::TooLarge)
    );
    assert!(ShareContent::item(card(), files(&[1; 33])).is_err());
    assert!(ShareContent::text(None, &"a".repeat(32 * 1024)).is_ok());
    assert!(ShareContent::text(None, &"a".repeat(32 * 1024 + 1)).is_err());
    let key = ShareLink::generate().unwrap().unlock(None).unwrap();
    let nonce = Nonce::generate().unwrap();
    let within = key.seal_bytes(&vec![0; MAX_SHARE_CONTENT_LEN], nonce);
    assert!(within.unwrap().len() <= MAX_SEALED_SHARE_LEN);
    assert_eq!(
        key.open(&vec![0; MAX_SEALED_SHARE_LEN + 1]).err(),
        Some(VaultError::TooLarge)
    );
}

#[test]
fn files_travel_under_their_own_keys_and_in_one_order() {
    let files = vec![file(3), file(70_000), file(0)];
    let content = ShareContent::item(card(), files.clone()).unwrap();
    let link = ShareLink::generate().unwrap();
    let share = link.seal(None, &content).unwrap();
    let ShareContent::Item { files: opened, .. } =
        link.unlock(None).unwrap().open(&share.sealed).unwrap()
    else {
        panic!("not an item");
    };
    let mut sorted = files;
    sorted.sort_by_key(Attachment::id);
    assert!(opened == sorted);
    let twice = vec![sorted[0].clone(), sorted[0].clone()];
    assert_eq!(
        ShareContent::item(card(), twice).err(),
        Some(VaultError::InvalidField)
    );
}

#[test]
fn the_copy_holds_only_what_the_sender_sees() {
    let (copy, left_out) = shared_copy(&card(), true).unwrap();
    assert!(copy.field("pin").is_none());
    assert_eq!(copy.fields().len(), 2);
    assert_eq!(left_out, [LeftOut::CardPin]);

    let mut login = Item::new(ItemKind::Login, "Example").unwrap();
    for field in [
        Field::text("username", FieldKind::Text, "ada")
            .unwrap()
            .with_section("Account")
            .unwrap(),
        Field::boolean("work", true).unwrap(),
        Field::text(
            "totp",
            FieldKind::Totp,
            "otpauth://totp/Example:ada?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        )
        .unwrap(),
        Field::reference("linked", ItemId([3; 16])).unwrap(),
    ] {
        login.push(field).unwrap();
    }
    let (copy, left_out) = shared_copy(&login, false).unwrap();
    assert_eq!(left_out, [LeftOut::OneTimeCode, LeftOut::Other]);
    let names: Vec<_> = copy.fields().iter().map(Field::name).collect();
    assert_eq!(names, ["username", "work"]);
    assert_eq!(copy.fields()[0].section(), Some("Account"));
    assert_eq!(copy.fields()[1].as_bool(), Some(true));
    let (copy, left_out) = shared_copy(&login, true).unwrap();
    assert!(copy.field("totp").is_some());
    assert_eq!(left_out, [LeftOut::Other]);
}

#[test]
fn unknown_item_data_does_not_reach_the_copy() {
    #[derive(serde::Serialize)]
    struct Later {
        v: u64,
        note: &'static str,
        #[serde(rename = "type")]
        kind: &'static str,
        title: &'static str,
        fields: [u8; 0],
    }
    let encoded = encode(&Later {
        v: 1,
        note: "made by a later version",
        kind: "login",
        title: "Example",
        fields: [],
    });
    let item = Item::from_cbor(&encoded).unwrap();
    assert_eq!(item.to_cbor().unwrap().as_slice(), encoded);
    let (copy, _) = shared_copy(&item, true).unwrap();
    assert!(
        !copy
            .to_cbor()
            .unwrap()
            .windows(5)
            .any(|part| part == b"later")
    );
}

#[test]
fn only_the_agreed_item_types_can_be_shared() {
    let shareable: Vec<_> = ItemKind::KNOWN
        .into_iter()
        .filter(is_shareable)
        .map(|kind| kind.name().to_owned())
        .collect();
    assert_eq!(
        shareable,
        [
            "login",
            "note",
            "card",
            "api-credential",
            "wifi",
            "document"
        ]
    );
    let passkey = Item::new(ItemKind::Passkey, "Example").unwrap();
    assert!(shared_copy(&passkey, false).is_err());
    assert!(ShareContent::item(passkey, Vec::new()).is_err());
}
