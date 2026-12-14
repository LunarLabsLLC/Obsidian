#![cfg(all(target_arch = "wasm32", feature = "share"))]

use obsidian_sync::attachment::{PART_CHUNKS, part_to_cbor};
use obsidian_sync::link::{LinkViewRequest, LinkViewResponse};
use obsidian_vault::{Attachment, AttachmentId, CHUNK_LEN, ShareContent};
use obsidian_wasm::ShareLink;
use serde_json::Value;
use wasm_bindgen_test::wasm_bindgen_test;

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../../spec/vectors/vault/share-link.json"
    ))
    .unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    data_encoding::HEXLOWER
        .decode(value.as_str().unwrap().as_bytes())
        .unwrap()
}

fn token(value: &Value) -> String {
    data_encoding::BASE64URL_NOPAD.encode(&bytes(value))
}

fn describe(copy: &obsidian_wasm::SharedCopy) -> Value {
    serde_json::from_str(&copy.describe()).unwrap()
}

#[wasm_bindgen_test]
fn a_link_with_and_without_a_passcode_opens_in_wasm() {
    let vectors = vectors();
    let link = ShareLink::parse(vectors["url"].as_str().unwrap())
        .ok()
        .unwrap();
    assert_eq!(link.id(), "EBESExQVFhcYGRobHB0eHw");
    assert_eq!(link.api_id(), vectors["id_hex"].as_str().unwrap());
    assert_eq!(link.status_token(), token(&vectors["status_token_hex"]));
    let plain = link.unlock(None).ok().unwrap();
    assert_eq!(plain.open_token(), token(&vectors["open_token_hex"]));
    let view = [9; 32];
    let body = plain.view_request(&view).ok().unwrap();
    let request = LinkViewRequest::from_cbor(&body).ok().unwrap();
    assert_eq!(request.view, view);
    assert_eq!(
        request.open_token.as_slice(),
        bytes(&vectors["open_token_hex"])
    );
    let passcode = &vectors["passcode"];
    let protected = link
        .unlock(passcode["passcode"].as_str().map(str::to_owned))
        .ok()
        .unwrap();
    assert_eq!(protected.open_token(), token(&passcode["open_token_hex"]));
    for case in vectors["cases"].as_array().unwrap() {
        let sealed = bytes(&case["sealed_hex"]);
        let (right, wrong) = if case["passcode"] == true {
            (&protected, &plain)
        } else {
            (&plain, &protected)
        };
        assert!(wrong.open(&sealed).is_err(), "{}", case["name"]);
        let copy = right
            .open_response(&LinkViewResponse { sealed }.to_cbor())
            .ok()
            .unwrap();
        if case["name"] == "text with a title" {
            assert_eq!(
                describe(&copy),
                serde_json::json!({
                    "kind": "text",
                    "title": "Holiday flat",
                    "text": "door code 4711\nback gate",
                })
            );
        }
    }
    assert!(ShareLink::parse("https://vault.example.org/s/EBESExQVFhcYGRobHB0eHw").is_err());
}

#[wasm_bindgen_test]
fn a_shared_file_opens_relay_parts_in_wasm() {
    let data: Vec<u8> = (0..1_200_011)
        .map(|offset| (offset / CHUNK_LEN) as u8)
        .collect();
    let file = Attachment::new(
        AttachmentId([7; 16]),
        "note.txt",
        data.len() as u64,
        obsidian_crypto::sha256(&data),
        0,
    )
    .unwrap();
    let sealed_chunks: Vec<_> = data
        .chunks(CHUNK_LEN)
        .enumerate()
        .map(|(index, bytes)| file.seal_chunk(index as u64, bytes).unwrap())
        .collect();
    let (first, second) = sealed_chunks.split_at(PART_CHUNKS as usize);
    let first_part = part_to_cbor(&first.concat());
    let second_part = part_to_cbor(&second.concat());
    let item = obsidian_model::Item::new(obsidian_model::ItemKind::Document, "Plan").unwrap();
    let content = ShareContent::item(item, vec![file]).unwrap();
    let made = obsidian_vault::ShareLink::generate().unwrap();
    let sealed = made.seal(None, &content).unwrap().sealed;
    let link = ShareLink::parse(&made.url("https://vault.example.org"))
        .ok()
        .unwrap();
    let copy = link.unlock(None).ok().unwrap().open(&sealed).ok().unwrap();
    let described = describe(&copy);
    assert_eq!(described["type"], "document");
    assert_eq!(described["files"][0]["name"], "note.txt");
    let id = described["files"][0]["id"].as_str().unwrap();
    assert_eq!(described["files"][0]["parts"], 2);
    let boundary = PART_CHUNKS as usize * CHUNK_LEN;
    assert_eq!(
        copy.open_part(id, 0, &first_part).unwrap(),
        data[..boundary]
    );
    assert_eq!(
        copy.open_part(id, 1, &second_part).unwrap(),
        data[boundary..]
    );
    assert!(copy.open_part(id, 2, &second_part).is_err());
    assert!(copy.open_part(id, 0, &second_part).is_err());
    let mut reordered = second.to_vec();
    reordered.swap(1, 2);
    assert!(
        copy.open_part(id, 1, &part_to_cbor(&reordered.concat()))
            .is_err()
    );
    assert_eq!(
        copy.open_chunk(id, 0, &first[0]).unwrap(),
        data[..CHUNK_LEN]
    );
    assert!(copy.open_chunk(id, 1, &first[0]).is_err());
    assert!(copy.open_chunk("00", 0, &first[0]).is_err());
}
