use data_encoding::BASE64URL_NOPAD;
use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_otp::{MAX_TEXT_LEN, is_invisible};

use crate::PasskeyError;
use crate::client_data::is_rp_id;
use crate::key::PrivateKey;

pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;
pub const MAX_USER_HANDLE_LEN: usize = 64;

const RELYING_PARTY: &str = "relying-party";
const USERNAME: &str = "username";
const USER_HANDLE: &str = "user-handle";
const CREDENTIAL_ID: &str = "credential-id";
pub const PRIVATE_KEY_FIELD: &str = "private-key";

pub struct Passkey<'a> {
    item: &'a Item,
    rp_id: &'a str,
    credential_id: Vec<u8>,
    user_handle: Vec<u8>,
}

impl<'a> Passkey<'a> {
    pub fn read(item: &'a Item) -> Option<Self> {
        if *item.kind() != ItemKind::Passkey {
            return None;
        }
        let bytes = |name, limit| {
            let bytes = BASE64URL_NOPAD.decode(text(item, name)?.as_bytes()).ok()?;
            (1..=limit).contains(&bytes.len()).then_some(bytes)
        };
        Some(Self {
            item,
            rp_id: text(item, RELYING_PARTY).filter(|rp_id| is_rp_id(rp_id))?,
            credential_id: bytes(CREDENTIAL_ID, MAX_CREDENTIAL_ID_LEN)?,
            user_handle: bytes(USER_HANDLE, MAX_USER_HANDLE_LEN)?,
        })
    }

    pub fn rp_id(&self) -> &'a str {
        self.rp_id
    }

    pub fn username(&self) -> Option<&'a str> {
        text(self.item, USERNAME)
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    pub fn user_handle(&self) -> &[u8] {
        &self.user_handle
    }

    pub fn answers(&self, rp_id: &str, allow: &[Vec<u8>]) -> bool {
        self.rp_id == rp_id && (allow.is_empty() || allow.contains(&self.credential_id))
    }

    pub(crate) fn private_key(&self) -> Result<PrivateKey, PasskeyError> {
        PrivateKey::decode(text(self.item, PRIVATE_KEY_FIELD).ok_or(PasskeyError::Damaged)?)
    }
}

pub(crate) fn new_item(
    rp_id: &str,
    username: &str,
    user_handle: &[u8],
    credential_id: &[u8],
    key: &PrivateKey,
) -> Result<Item, PasskeyError> {
    let username = shown(username);
    let fields = [
        (RELYING_PARTY, FieldKind::Text, rp_id),
        (USERNAME, FieldKind::Text, &username),
        (
            USER_HANDLE,
            FieldKind::Hidden,
            &BASE64URL_NOPAD.encode(user_handle),
        ),
        (
            CREDENTIAL_ID,
            FieldKind::Text,
            &BASE64URL_NOPAD.encode(credential_id),
        ),
        (PRIVATE_KEY_FIELD, FieldKind::Hidden, &key.encode()),
    ];
    let mut item = Item::new(ItemKind::Passkey, rp_id).map_err(|_| PasskeyError::InvalidRequest)?;
    for (name, kind, value) in fields {
        if !value.is_empty() {
            Field::text(name, kind, value)
                .and_then(|field| item.push(field))
                .map_err(|_| PasskeyError::InvalidRequest)?;
        }
    }
    Ok(item)
}

fn text<'a>(item: &'a Item, name: &str) -> Option<&'a str> {
    item.field(name)?.as_text()
}

fn shown(name: &str) -> String {
    let mut shown = String::new();
    for character in name
        .chars()
        .filter(|character| !character.is_control() && !is_invisible(*character))
    {
        if shown.len() + character.len_utf8() > MAX_TEXT_LEN {
            break;
        }
        shown.push(character);
    }
    shown.trim().to_owned()
}
