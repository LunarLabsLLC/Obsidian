use obsidian_crypto::{
    Argon2Profile, NONCE_LEN, Nonce, Purpose, SALT_LEN, Suite, TAG_LEN, decrypt,
    derive_password_key, encrypt, normalize_password, random_bytes,
};
use obsidian_model::{Item, is_valid_display_text};
use serde::de::{DeserializeOwned, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_bytes::{ByteArray, ByteBuf, Bytes};
use zeroize::Zeroizing;

use crate::builder::Collector;
use crate::format::bounded;
use crate::text::{display, printable};
use crate::{
    Format, Import, ImportError, ImportedItem, MAX_DATA_LEN, MAX_FILE_LEN, MAX_ITEMS, SkipReason,
};

pub const EXPORT_LABEL: &str = "obsidian/v1/export";
pub const EXPORT_VERSION: u64 = 1;
const PROFILE: Argon2Profile = Argon2Profile::Standard;

pub struct ExportVault<'a> {
    pub name: &'a str,
    pub items: Vec<ExportItem<'a>>,
}

pub struct ExportItem<'a> {
    pub item: &'a Item,
    pub folder: Option<&'a str>,
    pub tags: &'a [String],
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Envelope {
    v: u64,
    ct: ByteBuf,
    salt: ByteArray<SALT_LEN>,
    nonce: ByteArray<NONCE_LEN>,
    suite: u64,
    argon2: String,
    created: u64,
}

#[derive(Serialize)]
struct Header<'a> {
    v: u64,
    salt: &'a Bytes,
    label: &'a str,
    suite: u64,
    argon2: &'a str,
    created: u64,
}

#[derive(Serialize, Deserialize)]
struct Payload {
    v: u64,
    #[serde(deserialize_with = "bounded::list")]
    vaults: Vec<WireVault>,
}

#[derive(Serialize, Deserialize)]
struct WireVault {
    name: String,
    #[serde(deserialize_with = "bounded::list")]
    items: Vec<WireItem>,
}

#[derive(Serialize, Deserialize)]
struct WireItem {
    item: SecretBytes,
    #[serde(deserialize_with = "bounded::list")]
    tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    folder: Option<String>,
}

struct SecretBytes(Zeroizing<Vec<u8>>);

pub fn export(
    vaults: &[ExportVault<'_>],
    password: &str,
    created: u64,
) -> Result<Vec<u8>, ImportError> {
    let salt = random_bytes::<SALT_LEN>().map_err(|_| ImportError::Malformed)?;
    let nonce = Nonce::generate().map_err(|_| ImportError::Malformed)?;
    seal(vaults, password, created, salt, nonce)
}

fn seal(
    vaults: &[ExportVault<'_>],
    password: &str,
    created: u64,
    salt: [u8; SALT_LEN],
    nonce: Nonce,
) -> Result<Vec<u8>, ImportError> {
    let count: usize = vaults.iter().map(|vault| vault.items.len()).sum();
    if count > MAX_ITEMS {
        return Err(ImportError::TooManyItems);
    }
    let payload = Payload {
        v: EXPORT_VERSION,
        vaults: vaults
            .iter()
            .map(|vault| {
                Ok(WireVault {
                    name: vault.name.to_owned(),
                    items: vault
                        .items
                        .iter()
                        .map(|entry| {
                            Ok(WireItem {
                                item: SecretBytes(
                                    entry.item.to_cbor().map_err(|_| ImportError::Malformed)?,
                                ),
                                tags: entry.tags.to_vec(),
                                folder: entry.folder.map(str::to_owned),
                            })
                        })
                        .collect::<Result<_, ImportError>>()?,
                })
            })
            .collect::<Result<_, ImportError>>()?,
    };
    let plaintext = encode_secret(&payload);
    if plaintext.len() > MAX_DATA_LEN {
        return Err(ImportError::TooLarge);
    }
    let key = derive_password_key(&normalize_password(password), &salt, PROFILE)
        .map_err(|_| ImportError::UnsupportedKdf)?
        .derive(Purpose::Export);
    let aad = header(&salt, PROFILE.name(), created);
    let ciphertext = encrypt(&key, &nonce, &aad, &plaintext).map_err(|_| ImportError::Malformed)?;
    let file = encode(&Envelope {
        v: EXPORT_VERSION,
        ct: ByteBuf::from(ciphertext),
        salt: ByteArray::new(salt),
        nonce: ByteArray::new(*nonce.as_bytes()),
        suite: Suite::Two.id(),
        argon2: PROFILE.name().to_owned(),
        created,
    });
    if file.len() > MAX_FILE_LEN {
        return Err(ImportError::TooLarge);
    }
    Ok(file)
}

pub(crate) fn decode_envelope(bytes: &[u8]) -> Result<Envelope, ImportError> {
    let envelope: Envelope = decode_canonical(bytes, MAX_FILE_LEN)?;
    if envelope.v != EXPORT_VERSION || Suite::from_id(envelope.suite).is_none() {
        return Err(ImportError::UnknownFormat);
    }
    if envelope.ct.len() < TAG_LEN {
        return Err(ImportError::Malformed);
    }
    Argon2Profile::from_name(&envelope.argon2).ok_or(ImportError::UnsupportedKdf)?;
    Ok(envelope)
}

pub(crate) fn open(bytes: &[u8], password: Option<&[u8]>) -> Result<Import, ImportError> {
    let envelope = decode_envelope(bytes)?;
    let password = password.ok_or(ImportError::PasswordRequired)?;
    let password = std::str::from_utf8(password).map_err(|_| ImportError::WrongPassword)?;
    let profile = Argon2Profile::from_name(&envelope.argon2).ok_or(ImportError::UnsupportedKdf)?;
    let salt = envelope.salt.into_array();
    let key = derive_password_key(&normalize_password(password), &salt, profile)
        .map_err(|_| ImportError::UnsupportedKdf)?
        .derive(Purpose::Export);
    let plaintext = decrypt(
        &key,
        &Nonce::from_bytes(envelope.nonce.into_array()),
        &header(&salt, &envelope.argon2, envelope.created),
        &envelope.ct,
    )
    .map_err(|_| ImportError::WrongPassword)?;
    read_payload(plaintext.as_bytes())
}

pub(crate) fn read_payload(bytes: &[u8]) -> Result<Import, ImportError> {
    let payload: Payload = decode_canonical(bytes, MAX_DATA_LEN)?;
    if payload.v != EXPORT_VERSION {
        return Err(ImportError::UnknownFormat);
    }
    let mut collector = Collector::default();
    for vault in payload.vaults {
        for entry in vault.items {
            let item = Item::from_cbor(&entry.item.0).map_err(|_| ImportError::Malformed)?;
            let kind = item.kind().name();
            if !is_valid_display_text(kind) {
                collector.skip(
                    Some(item.title()),
                    SkipReason::UnsupportedType(printable(kind)),
                )?;
                continue;
            }
            collector.push(ImportedItem {
                item,
                vault: display(&vault.name),
                folder: entry.folder.as_deref().and_then(display),
                tags: entry.tags.iter().filter_map(|tag| display(tag)).collect(),
                warnings: Vec::new(),
            })?;
        }
    }
    Ok(collector.finish(Format::ObsidianExport))
}

fn header(salt: &[u8], argon2: &str, created: u64) -> Vec<u8> {
    encode(&Header {
        v: EXPORT_VERSION,
        salt: Bytes::new(salt),
        label: EXPORT_LABEL,
        suite: Suite::Two.id(),
        argon2,
        created,
    })
}

fn encode(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}

fn encode_secret(value: &impl Serialize) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::new());
    ciborium::into_writer(value, &mut *bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}

fn decode_canonical<T: Serialize + DeserializeOwned>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, ImportError> {
    if bytes.len() > limit {
        return Err(ImportError::TooLarge);
    }
    let mut scratch = Zeroizing::new(vec![0u8; bytes.len().max(1)]);
    let value: T =
        ciborium::de::from_reader_with_buffer(bytes, scratch.as_mut_slice()).map_err(|error| {
            match error {
                ciborium::de::Error::Semantic(_, message)
                    if message.starts_with(bounded::TOO_MANY) =>
                {
                    ImportError::TooManyItems
                }
                _ => ImportError::Malformed,
            }
        })?;
    if encode_secret(&value).as_slice() != bytes {
        return Err(ImportError::Malformed);
    }
    Ok(value)
}

impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SecretVisitor;

        impl Visitor<'_> for SecretVisitor {
            type Value = SecretBytes;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a byte string")
            }

            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<SecretBytes, E> {
                let mut copy = Zeroizing::new(Vec::with_capacity(bytes.len()));
                copy.extend_from_slice(bytes);
                Ok(SecretBytes(copy))
            }
        }

        deserializer.deserialize_bytes(SecretVisitor)
    }
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXLOWER;
    use hkdf::Hkdf;
    use obsidian_model::{AttachmentId, Field, FieldKind, ItemId, ItemKind};
    use serde_json::{Value, json};
    use sha2::Sha256;

    use super::*;

    const VECTOR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../spec/vectors/import/obsidian-export.json"
    );
    const PASSWORD: &str = "correct horse battery staple";
    const SALT: [u8; SALT_LEN] = *b"obsidian-salt-16";
    const NONCE: [u8; NONCE_LEN] = *b"obsidian-export-nonce-24";
    const CREATED: u64 = 1_767_225_600;

    fn hex(bytes: &[u8]) -> String {
        HEXLOWER.encode(bytes)
    }

    fn unhex(text: &Value) -> Vec<u8> {
        HEXLOWER.decode(text.as_str().unwrap().as_bytes()).unwrap()
    }

    fn item(kind: ItemKind, title: &str, fields: &[(&str, FieldKind, &str)]) -> Item {
        let mut item = Item::new(kind, title).unwrap();
        for (name, kind, value) in fields {
            item.push(Field::text(name, kind.clone(), value).unwrap())
                .unwrap();
        }
        item
    }

    fn vector_items() -> [Item; 3] {
        [
            item(
                ItemKind::Login,
                "Example",
                &[
                    ("username", FieldKind::Text, "alice@example.com"),
                    ("password", FieldKind::Hidden, "synthetic-export-password"),
                    ("url", FieldKind::Url, "https://example.com"),
                    (
                        "totp",
                        FieldKind::Totp,
                        "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example",
                    ),
                ],
            ),
            item(
                ItemKind::Note,
                "Recipe",
                &[("note", FieldKind::Multiline, "synthetic\nnote")],
            ),
            item(
                ItemKind::Card,
                "Debit",
                &[
                    ("number", FieldKind::Hidden, "4111111111111111"),
                    ("expiry", FieldKind::Text, "07/2031"),
                ],
            ),
        ]
    }

    fn vector_vaults(items: &[Item; 3]) -> [ExportVault<'_>; 2] {
        static TAGS: std::sync::LazyLock<Vec<String>> =
            std::sync::LazyLock::new(|| vec!["shopping".to_owned(), "synthetic".to_owned()]);
        [
            ExportVault {
                name: "Personal",
                items: vec![
                    ExportItem {
                        item: &items[0],
                        folder: Some("Work"),
                        tags: &TAGS,
                    },
                    ExportItem {
                        item: &items[1],
                        folder: None,
                        tags: &[],
                    },
                ],
            },
            ExportVault {
                name: "Family",
                items: vec![ExportItem {
                    item: &items[2],
                    folder: None,
                    tags: &[],
                }],
            },
        ]
    }

    fn password_key() -> Zeroizing<[u8; 32]> {
        derive_password_key(&normalize_password(PASSWORD), &SALT, PROFILE)
            .unwrap()
            .into_zeroizing()
    }

    fn render() -> Value {
        let items = vector_items();
        let vaults = vector_vaults(&items);
        let file = seal(&vaults, PASSWORD, CREATED, SALT, Nonce::from_bytes(NONCE)).unwrap();
        let envelope = decode_envelope(&file).unwrap();
        let mut export_key = [0u8; 32];
        Hkdf::<Sha256>::new(None, password_key().as_slice())
            .expand(EXPORT_LABEL.as_bytes(), &mut export_key)
            .unwrap();
        let payload = decrypt(
            &derive_password_key(&normalize_password(PASSWORD), &SALT, PROFILE)
                .unwrap()
                .derive(Purpose::Export),
            &Nonce::from_bytes(NONCE),
            &header(&SALT, PROFILE.name(), CREATED),
            &envelope.ct,
        )
        .unwrap();
        json!({
            "description": "Obsidian encrypted export v1. key = Argon2id(NFKC(password), salt, profile); export_key = HKDF-SHA-256(no salt, key, label); ct = XChaCha20-Poly1305(export_key, nonce, aad = canonical CBOR {v, salt, label, suite, argon2, created}, payload). The file and the payload are canonical CBOR.",
            "label": EXPORT_LABEL,
            "password": PASSWORD,
            "argon2": PROFILE.name(),
            "argon2_memory_kib": PROFILE.memory_kib(),
            "argon2_iterations": PROFILE.iterations(),
            "argon2_parallelism": PROFILE.parallelism(),
            "salt_hex": hex(&SALT),
            "nonce_hex": hex(&NONCE),
            "created": CREATED,
            "password_key_hex": hex(password_key().as_slice()),
            "export_key_hex": hex(&export_key),
            "aad_hex": hex(&header(&SALT, PROFILE.name(), CREATED)),
            "vaults": vaults.iter().map(|vault| json!({
                "name": vault.name,
                "items": vault.items.iter().map(|entry| {
                    let mut item = json!({
                        "item_hex": hex(&entry.item.to_cbor().unwrap()),
                        "tags": entry.tags,
                    });
                    if let Some(folder) = entry.folder {
                        item["folder"] = json!(folder);
                    }
                    item
                }).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "payload_hex": hex(payload.as_bytes()),
            "ct_hex": hex(&envelope.ct),
            "file_hex": hex(&file),
        })
    }

    #[test]
    #[ignore = "rewrites spec/vectors/import/obsidian-export.json"]
    fn refresh_vector() {
        let rendered = serde_json::to_string_pretty(&render()).unwrap();
        std::fs::write(VECTOR, rendered + "\n").unwrap();
    }

    #[test]
    fn the_shared_vector_is_reproduced_and_opens() {
        let stored: Value =
            serde_json::from_str(&std::fs::read_to_string(VECTOR).unwrap()).unwrap();
        assert_eq!(render(), stored);
        let import = open(&unhex(&stored["file_hex"]), Some(PASSWORD.as_bytes())).unwrap();
        assert_eq!(import.format, Format::ObsidianExport);
        let expected = vector_items();
        let opened: Vec<_> = import
            .items
            .iter()
            .map(|imported| {
                (
                    imported.vault.as_deref().unwrap(),
                    imported.folder.as_deref(),
                    imported.tags.clone(),
                    hex(&imported.item.to_cbor().unwrap()),
                )
            })
            .collect();
        assert_eq!(
            opened,
            [
                (
                    "Personal",
                    Some("Work"),
                    vec!["shopping".to_owned(), "synthetic".to_owned()],
                    hex(&expected[0].to_cbor().unwrap()),
                ),
                (
                    "Personal",
                    None,
                    Vec::new(),
                    hex(&expected[1].to_cbor().unwrap())
                ),
                (
                    "Family",
                    None,
                    Vec::new(),
                    hex(&expected[2].to_cbor().unwrap())
                ),
            ]
        );
    }

    #[test]
    fn a_wrong_password_or_any_changed_byte_fails_closed() {
        let stored: Value =
            serde_json::from_str(&std::fs::read_to_string(VECTOR).unwrap()).unwrap();
        let file = unhex(&stored["file_hex"]);
        assert!(crate::needs_password(&file));
        assert_eq!(open(&file, None).err(), Some(ImportError::PasswordRequired));
        assert_eq!(
            open(&file, Some(b"Correct horse battery staple")).err(),
            Some(ImportError::WrongPassword)
        );
        let envelope = decode_envelope(&file).unwrap();
        let resealed = |change: &dyn Fn(&mut Envelope)| {
            let mut copy = decode_envelope(&file).unwrap();
            change(&mut copy);
            encode(&copy)
        };
        for tampered in [
            resealed(&|envelope| envelope.created += 1),
            resealed(&|envelope| envelope.salt = ByteArray::new([7; SALT_LEN])),
            resealed(&|envelope| envelope.nonce = ByteArray::new([7; NONCE_LEN])),
            resealed(&|envelope| {
                let last = envelope.ct.len() - 1;
                envelope.ct[last] ^= 1;
            }),
            resealed(&|envelope| envelope.argon2 = "constrained".to_owned()),
        ] {
            assert_eq!(
                open(&tampered, Some(PASSWORD.as_bytes())).err(),
                Some(ImportError::WrongPassword)
            );
        }
        assert_eq!(
            open(
                &resealed(&|envelope| envelope.argon2 = "weak".to_owned()),
                Some(PASSWORD.as_bytes())
            )
            .err(),
            Some(ImportError::UnsupportedKdf)
        );
        for unknown in [
            resealed(&|envelope| envelope.v = 2),
            resealed(&|envelope| envelope.suite = 9),
        ] {
            assert_eq!(
                open(&unknown, Some(PASSWORD.as_bytes())).err(),
                Some(ImportError::UnknownFormat)
            );
        }
        assert_eq!(envelope.ct.len(), unhex(&stored["ct_hex"]).len());
        let mut trailing = file.clone();
        trailing.push(0);
        assert_eq!(
            open(&trailing, Some(PASSWORD.as_bytes())).err(),
            Some(ImportError::Malformed)
        );
        let payload = unhex(&stored["payload_hex"]);
        let mut long_form = vec![0xB8, 2];
        long_form.extend_from_slice(&payload[1..]);
        assert_eq!(read_payload(&long_form).err(), Some(ImportError::Malformed));
    }

    #[test]
    fn every_item_kind_and_field_type_survives_a_round_trip() {
        let mut items = Vec::new();
        for kind in ItemKind::KNOWN {
            let mut item = Item::new(kind.clone(), &format!("{} item", kind.name())).unwrap();
            for field in [
                Field::text("text", FieldKind::Text, "plain"),
                Field::text("hidden", FieldKind::Hidden, "  secret\nvalue  "),
                Field::text("url", FieldKind::Url, "https://example.com/path?q=1"),
                Field::text("email", FieldKind::Email, "pat@example.com"),
                Field::text("phone", FieldKind::Phone, "+1 555 0100"),
                Field::text("date", FieldKind::Date, "2031-07-01"),
                Field::text("number", FieldKind::Number, "42"),
                Field::boolean("flag", true),
                Field::text(
                    "totp",
                    FieldKind::Totp,
                    "otpauth://totp/Example:pat?secret=JBSWY3DPEHPK3PXP&issuer=Example",
                ),
                Field::attachment("file", AttachmentId([3; 16])),
                Field::reference("linked", ItemId([4; 16])),
                Field::text("note", FieldKind::Multiline, "line one\nline two"),
                Field::text("sectioned", FieldKind::Text, "inside")
                    .and_then(|field| field.with_section("Extra")),
            ] {
                item.push(field.unwrap()).unwrap();
            }
            items.push(item);
        }
        let tags = vec!["one".to_owned()];
        let vaults = [ExportVault {
            name: "Everything",
            items: items
                .iter()
                .map(|item| ExportItem {
                    item,
                    folder: Some("Folder"),
                    tags: &tags,
                })
                .collect(),
        }];
        let file = export(&vaults, PASSWORD, CREATED).unwrap();
        let import = crate::parse(&file, Some(PASSWORD.as_bytes())).unwrap();
        assert_eq!(import.items.len(), ItemKind::KNOWN.len());
        for (original, imported) in items.iter().zip(&import.items) {
            assert_eq!(
                original.to_cbor().unwrap().as_slice(),
                imported.item.to_cbor().unwrap().as_slice(),
                "{}",
                original.kind().name()
            );
            assert_eq!(imported.vault.as_deref(), Some("Everything"));
            assert_eq!(imported.folder.as_deref(), Some("Folder"));
            assert_eq!(imported.tags, tags);
        }
        let other = export(&vaults, PASSWORD, CREATED).unwrap();
        assert_ne!(file, other);
    }

    #[test]
    fn vault_folder_and_tag_names_from_the_file_carry_no_control_characters() {
        let mut item = Item::new(ItemKind::Login, "Site").unwrap();
        item.push(Field::text("password", FieldKind::Hidden, "  secret\nvalue  ").unwrap())
            .unwrap();
        let tags = vec!["a\u{1b}[1mb".to_owned(), "\u{1b}\u{7}".to_owned()];
        let vaults = [ExportVault {
            name: "Work\u{1b}]0;PWNED\u{7}",
            items: vec![ExportItem {
                item: &item,
                folder: Some("\u{1b}[2JFolder\r"),
                tags: &tags,
            }],
        }];
        let file = export(&vaults, PASSWORD, CREATED).unwrap();
        let import = crate::parse(&file, Some(PASSWORD.as_bytes())).unwrap();
        let imported = &import.items[0];
        assert_eq!(imported.vault.as_deref(), Some("Work ]0;PWNED"));
        assert_eq!(imported.folder.as_deref(), Some("[2JFolder"));
        assert_eq!(imported.tags, ["a [1mb"]);
        assert_eq!(
            item.to_cbor().unwrap().as_slice(),
            imported.item.to_cbor().unwrap().as_slice()
        );
    }

    fn with_type(name: &str) -> Item {
        let login = Item::new(ItemKind::Login, "Site")
            .unwrap()
            .to_cbor()
            .unwrap();
        let at = login
            .windows(6)
            .position(|window| window == b"\x65login")
            .unwrap();
        let mut bytes = login.to_vec();
        bytes[at + 1..at + 6].copy_from_slice(name.as_bytes());
        Item::from_cbor(&bytes).unwrap()
    }

    #[test]
    fn an_item_type_name_with_control_characters_is_skipped_with_a_cleaned_name() {
        let hostile = with_type("\u{1b}[2Jx");
        let newer = with_type("token");
        let vaults = [ExportVault {
            name: "Work",
            items: vec![
                ExportItem {
                    item: &hostile,
                    folder: None,
                    tags: &[],
                },
                ExportItem {
                    item: &newer,
                    folder: None,
                    tags: &[],
                },
            ],
        }];
        let file = export(&vaults, PASSWORD, CREATED).unwrap();
        let import = crate::parse(&file, Some(PASSWORD.as_bytes())).unwrap();
        assert_eq!(
            import.skipped,
            [crate::Skipped {
                source_name: Some("Site".to_owned()),
                reason: crate::SkipReason::UnsupportedType("[2Jx".to_owned()),
            }]
        );
        assert_eq!(import.items.len(), 1);
        assert_eq!(import.items[0].item.kind().name(), "token");
    }
}
