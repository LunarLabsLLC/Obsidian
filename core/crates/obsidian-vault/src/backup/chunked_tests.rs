use super::*;
use crate::{CHUNK_LEN, SEALED_CHUNK_LEN};
use obsidian_model::{Field, FieldKind, Item, ItemKind};
use serde_json::{Value, json};

const VECTOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../spec/vectors/vault/backup-chunked.json"
);
const SINGLE_PIECE: &str = include_str!("../../../../../spec/vectors/vault/backup.json");
const PASSWORD: &[u8] = b"long synthetic backup password";

fn vector() -> Value {
    serde_json::from_str(&std::fs::read_to_string(VECTOR).unwrap()).unwrap()
}

fn bytes(json: &Value, name: &str) -> Vec<u8> {
    hex::decode(json[name].as_str().unwrap()).unwrap()
}

fn recovery_key(json: &Value) -> RecoveryKey {
    RecoveryKey::parse(json["recovery_key"].as_str().unwrap()).unwrap()
}

fn large_contents() -> Vec<u8> {
    let single: Value = serde_json::from_str(SINGLE_PIECE).unwrap();
    let mut contents = BackupContents::from_cbor(&bytes(&single, "contents_hex")).unwrap();
    for index in 1..=3u8 {
        let mut note = Item::new(ItemKind::Note, &format!("Note {index}")).unwrap();
        for (name, fill) in [("first", "a"), ("second", "b")] {
            let text = fill.repeat(25_000);
            note.push(Field::text(name, FieldKind::Multiline, &text).unwrap())
                .unwrap();
        }
        contents.vaults[0]
            .entries
            .push((ItemId([0xF0 | index; ID_LEN]), Record::new(note, 1)));
    }
    contents.to_cbor().unwrap().to_vec()
}

fn runs(bytes: &[u8]) -> Vec<Value> {
    let mut parts = Vec::new();
    let mut literal = Vec::new();
    for run in bytes.chunk_by(|left, right| left == right) {
        if run.len() < 64 {
            literal.extend_from_slice(run);
        } else {
            parts.push(json!({"hex": hex::encode(std::mem::take(&mut literal)), "times": 1}));
            parts.push(json!({"hex": hex::encode([run[0]]), "times": run.len()}));
        }
    }
    parts.push(json!({"hex": hex::encode(literal), "times": 1}));
    parts
}

fn joined(parts: &Value) -> Vec<u8> {
    parts
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|part| bytes(part, "hex").repeat(part["times"].as_u64().unwrap() as usize))
        .collect()
}

#[test]
#[ignore = "rewrites spec/vectors/vault/backup-chunked.json"]
fn refresh_vector() {
    let single: Value = serde_json::from_str(SINGLE_PIECE).unwrap();
    let recovery = recovery_key(&single);
    let password = bytes(&single, "password_hex");
    let created = single["created"].as_u64().unwrap();
    let contents = large_contents();
    let file = BackupFile::seal(
        &contents,
        Some(&recovery.sealing_key().unwrap().public_key()),
        Some(&password),
        created,
        Some(&derive_backup_auth(&recovery)),
    )
    .unwrap();
    let backup_key = file
        .password
        .unwrap()
        .open(&password, PasswordTarget::BackupKey)
        .unwrap();
    let aad = header_aad(CHUNKED_VERSION, created);
    let manifest = obsidian_crypto::decrypt(
        &backup_key.derive(Purpose::Backup),
        &file.nonce,
        &aad,
        &file.ciphertext,
    )
    .unwrap();
    let chunks = file.chunks.as_deref().unwrap();
    let whole = file.to_bytes();
    let rendered = json!({
        "description": "Encrypted backup files, format version 2 (issue #486). A file is one canonical CBOR header, the version 1 map with v = 2, followed by the sealed chunks of one attachment stream and nothing else. The header ct opens under the backup key as in version 1, with the version 2 in its AAD, and holds an attachment manifest named \"contents\": a one-off key, nonce prefix and id, the size and the SHA-256 of the contents. The chunks are the attachment stream of attachment.json under that manifest, so their position, the last chunk, the chunk count and the file they belong to are authenticated. The mac is HMAC-SHA-256 over the contents as in version 1. contents_parts holds the contents as hex strings to repeat.",
        "confirmed_by": "header, manifest, chunk associated data and mac rebuilt with the Python standard library in spec/tools/check_vectors.py; the recovery slot and the header ciphertext opened and every chunk sealed again and opened with pyca/cryptography in spec/tools/check_signatures.py; the password slot is opened by the Rust tests only",
        "recovery_key": single["recovery_key"],
        "password_hex": single["password_hex"],
        "created": created,
        "backup_key_hex": hex::encode(*backup_key.into_zeroizing()),
        "aad_hex": hex::encode(&aad),
        "manifest_hex": hex::encode(manifest.as_bytes()),
        "mac_hex": hex::encode(file.mac.unwrap()),
        "header_hex": hex::encode(&whole[..whole.len() - chunks.len()]),
        "chunk_sha256_hex": chunks
            .chunks(SEALED_CHUNK_LEN)
            .map(|chunk| hex::encode(obsidian_crypto::sha256(chunk)))
            .collect::<Vec<_>>(),
        "file_len": whole.len(),
        "file_sha256_hex": hex::encode(obsidian_crypto::sha256(&whole)),
        "contents_parts": runs(&contents),
    });
    std::fs::write(
        VECTOR,
        serde_json::to_string_pretty(&rendered).unwrap() + "\n",
    )
    .unwrap();
}

#[test]
fn the_shared_chunked_backup_is_rebuilt_and_opens() {
    let vector = vector();
    let contents = joined(&vector["contents_parts"]);
    assert_eq!(contents, large_contents());
    let mut file = bytes(&vector, "header_hex");
    file.extend_from_slice(&chunked::seal(&bytes(&vector, "manifest_hex"), &contents).unwrap());
    assert_eq!(file.len() as u64, vector["file_len"].as_u64().unwrap());
    assert_eq!(
        hex::encode(obsidian_crypto::sha256(&file)),
        vector["file_sha256_hex"].as_str().unwrap()
    );
    let backup = BackupFile::from_bytes(&file).unwrap();
    assert_eq!(backup.to_bytes(), file);
    let recovery = recovery_key(&vector);
    let password = bytes(&vector, "password_hex");
    for unlock in [
        BackupUnlock::RecoveryKey(&recovery),
        BackupUnlock::Password(&password),
    ] {
        assert_eq!(*backup.open(unlock).unwrap().to_cbor().unwrap(), contents);
    }
}

fn sealed(recovery: &RecoveryKey, created: u64) -> Vec<u8> {
    BackupFile::seal(
        &large_contents(),
        Some(&recovery.sealing_key().unwrap().public_key()),
        Some(PASSWORD),
        created,
        Some(&derive_backup_auth(recovery)),
    )
    .unwrap()
    .to_bytes()
}

fn refused(recovery: &RecoveryKey, file: &[u8]) -> bool {
    let Ok(backup) = BackupFile::from_bytes(file) else {
        return true;
    };
    backup.open(BackupUnlock::RecoveryKey(recovery)).is_err()
        && backup.open(BackupUnlock::Password(PASSWORD)).is_err()
}

#[test]
fn a_cut_reordered_or_mixed_backup_is_refused() {
    let recovery = RecoveryKey::generate().unwrap();
    let file = sealed(&recovery, 1);
    let other = sealed(&recovery, 1);
    assert!(!refused(&recovery, &file));
    let start = file.len() - 3 * SEALED_CHUNK_LEN;
    let (header, body) = file.split_at(start);
    let chunks: Vec<&[u8]> = body.chunks(SEALED_CHUNK_LEN).collect();
    let foreign: Vec<&[u8]> = other[other.len() - 3 * SEALED_CHUNK_LEN..]
        .chunks(SEALED_CHUNK_LEN)
        .collect();
    let [first, second, last] = chunks[..] else {
        panic!("three chunks expected");
    };
    let mut flipped = last.to_vec();
    flipped[SEALED_CHUNK_LEN - 1] ^= 1;
    for (name, body) in [
        ("no chunks", vec![]),
        ("last chunk dropped", vec![first, second]),
        ("middle chunk dropped", vec![first, last]),
        ("first chunk dropped", vec![second, last]),
        ("two chunks swapped", vec![second, first, last]),
        ("last chunk moved", vec![first, last, second]),
        ("chunk duplicated", vec![first, first, second, last]),
        ("chunk in place of another", vec![first, first, last]),
        ("last chunk repeated", vec![first, second, last, last]),
        ("cut inside a chunk", vec![first, second, &last[..100]]),
        ("one byte short", vec![first, second, &last[1..]]),
        ("trailing byte", vec![first, second, last, &[0]]),
        (
            "trailing chunk",
            vec![first, second, last, &[0; SEALED_CHUNK_LEN]],
        ),
        ("flipped tag byte", vec![first, second, &flipped]),
        ("chunk of another backup", vec![first, foreign[1], last]),
        ("chunks of another backup", foreign.clone()),
    ] {
        assert!(
            refused(&recovery, &[header, &body.concat()].concat()),
            "opened with {name}"
        );
    }
}

fn reseal(file: &[u8], change: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>)) -> Vec<u8> {
    let mut backup = BackupFile::from_bytes(file).unwrap();
    let key = backup
        .password
        .unwrap()
        .open(PASSWORD, PasswordTarget::BackupKey)
        .unwrap()
        .derive(Purpose::Backup);
    let aad = header_aad(CHUNKED_VERSION, backup.created);
    let mut manifest = obsidian_crypto::decrypt(&key, &backup.nonce, &aad, &backup.ciphertext)
        .unwrap()
        .as_bytes()
        .to_vec();
    let mut chunks = backup.chunks.take().unwrap().into_owned();
    change(&mut manifest, &mut chunks);
    backup.ciphertext = obsidian_crypto::encrypt(&key, &backup.nonce, &aad, &manifest).unwrap();
    backup.chunks = Some(Cow::Owned(chunks));
    backup.to_bytes()
}

fn with_field(manifest: &[u8], name: &str, value: ciborium::Value) -> Vec<u8> {
    let mut map: ciborium::Value = ciborium::from_reader(manifest).unwrap();
    for (key, old) in map.as_map_mut().unwrap() {
        if key.as_text() == Some(name) {
            *old = value.clone();
        }
    }
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out).unwrap();
    out
}

#[test]
fn a_resealed_manifest_cannot_change_the_count_or_the_contents() {
    let recovery = RecoveryKey::generate().unwrap();
    let file = sealed(&recovery, 1);
    let size = large_contents().len() as u64;
    for (name, size, keep) in [
        ("one chunk fewer", size - CHUNK_LEN as u64, 2),
        ("one chunk more", size + CHUNK_LEN as u64, 3),
        ("another size in the same count", size - 1, 3),
        ("a size beyond the limit", 1 << 40, 3),
    ] {
        let resealed = reseal(&file, |manifest, chunks| {
            *manifest = with_field(manifest, "size", size.into());
            chunks.truncate(keep * SEALED_CHUNK_LEN);
        });
        assert!(refused(&recovery, &resealed), "opened with {name}");
    }
    let resealed = reseal(&file, |manifest, _| {
        *manifest = with_field(manifest, "sha256", ciborium::Value::Bytes(vec![7; 32]));
    });
    assert!(refused(&recovery, &resealed));

    let planted = BackupContents {
        personal: VaultId([9; ID_LEN]),
        vaults: Vec::new(),
    }
    .to_cbor()
    .unwrap();
    let resealed = reseal(&file, |manifest, chunks| {
        *manifest = chunked::manifest(&planted, 1).unwrap().to_vec();
        *chunks = chunked::seal(manifest, &planted).unwrap();
    });
    let resealed = BackupFile::from_bytes(&resealed).unwrap();
    assert!(resealed.open(BackupUnlock::Password(PASSWORD)).is_ok());
    assert_eq!(
        resealed.open(BackupUnlock::RecoveryKey(&recovery)).err(),
        Some(VaultError::Tampered)
    );
}

#[test]
fn the_header_is_bound_to_its_version_and_bounded() {
    let recovery = RecoveryKey::generate().unwrap();
    let file = sealed(&recovery, 1);
    let start = file.len() - 3 * SEALED_CHUNK_LEN;
    let mut relabelled = file[..start].to_vec();
    relabelled[3] = 1;
    assert!(refused(&recovery, &relabelled));
    let mut newer = file.clone();
    newer[3] = 3;
    assert!(refused(&recovery, &newer));
    assert_eq!(
        open_backup(&newer, &recovery).err(),
        Some(BackupOpenError::Unopened)
    );
    let mut long = file[..start].to_vec();
    long.resize(chunked::MAX_CHUNKED_LEN + 1, 0);
    assert_eq!(
        BackupFile::from_bytes(&long).err(),
        Some(VaultError::TooLarge)
    );
    let mut wide = file.clone();
    wide.splice(3..4, [0x18, 2]);
    assert!(BackupFile::from_bytes(&wide).is_err());
}

#[test]
fn contents_over_the_limit_are_refused_before_sealing() {
    let contents = vec![0; chunked::MAX_CONTENTS_LEN + 1];
    assert_eq!(
        BackupFile::seal(&contents, None, Some(PASSWORD), 1, None).err(),
        Some(VaultError::TooLarge)
    );
    assert!(chunked::manifest(&contents[1..], 1).is_ok());
}

#[test]
fn more_items_than_a_file_may_hold_are_refused_both_ways() {
    let entries = |count: usize, len: usize| -> Vec<WireItem> {
        (0..count)
            .map(|_| WireItem {
                id: ByteArray::new([1; ID_LEN]),
                record: SecretBytes(Zeroizing::new(vec![0; len])),
            })
            .collect()
    };
    let wire = |entries| {
        encode(&WireContents {
            vaults: vec![WireVault {
                id: ByteArray::new([1; ID_LEN]),
                meta: SecretBytes(Zeroizing::new(Vec::new())),
                entries,
                folders: Vec::new(),
            }],
            personal: ByteArray::new([1; ID_LEN]),
        })
    };
    for (count, error) in [
        (MAX_CONTENTS_ITEMS, VaultError::Malformed),
        (MAX_CONTENTS_ITEMS + 1, VaultError::TooLarge),
    ] {
        let contents = wire(entries(count, 200));
        assert!(contents.len() > MAX_SINGLE_PIECE_LEN);
        assert_eq!(BackupContents::from_cbor(&contents).err(), Some(error));
    }
    let record = || Record::new(Item::new(ItemKind::Note, "n").unwrap(), 1);
    let contents = BackupContents {
        personal: VaultId([1; ID_LEN]),
        vaults: vec![BackupVault {
            id: VaultId([1; ID_LEN]),
            vault: Vault::new(VaultKind::Personal, "Personal".to_owned(), 0).unwrap(),
            folders: Vec::new(),
            entries: (0..=MAX_CONTENTS_ITEMS)
                .map(|_| (ItemId([1; ID_LEN]), record()))
                .collect(),
        }],
    };
    assert_eq!(contents.to_cbor().err(), Some(VaultError::TooLarge));
}
