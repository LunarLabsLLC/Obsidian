use obsidian_model::{Field, FieldKind, Item, ItemKind, is_valid_display_text};
use obsidian_otp::OtpUri;
use obsidian_passkey::PRIVATE_KEY_FIELD;
use obsidian_security::{Check, Dismissal, FINGERPRINT_LEN};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use zeroize::Zeroizing;

use super::attachment::{Attachment, MAX_ATTACHMENTS, WireAttachment, valid_set};
use crate::cbor::{SecretBytes, decode_canonical, encode_secret};
use crate::{ID_LEN, ItemId, VaultError};
use obsidian_model::AttachmentId;

pub const MAX_LIST_LEN: usize = 32;
pub const MAX_RECORD_LEN: usize = 256 * 1024;
pub const MAX_VAULT_ITEMS: usize = 10_000;
pub const MAX_HISTORY: usize = 20;
pub(crate) const ITEM_TYPE: &str = "item";

pub struct Record {
    item: Item,
    tags: Vec<String>,
    folder: Option<ItemId>,
    favourite: Option<u64>,
    order: u64,
    created: u64,
    updated: u64,
    trashed: Option<u64>,
    history: Vec<Revision>,
    attachments: Vec<Attachment>,
    dismissed: Vec<Dismissal>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Revision {
    item: Zeroizing<Vec<u8>>,
    saved: u64,
}

pub enum RecordEdit {
    Item(Item),
    Tags(Vec<String>),
    Folder(Option<ItemId>),
    Attach(Attachment),
    Detach(AttachmentId),
}

impl std::fmt::Debug for Revision {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Revision")
            .field("saved", &self.saved)
            .finish_non_exhaustive()
    }
}

impl Revision {
    pub(crate) fn new(item: Zeroizing<Vec<u8>>, saved: u64) -> Self {
        Self { item, saved }
    }

    pub fn item(&self) -> Result<Item, VaultError> {
        Item::from_cbor(&self.item).map_err(|_| VaultError::InvalidField)
    }

    pub fn saved(&self) -> u64 {
        self.saved
    }

    pub(crate) fn bytes(&self) -> &Zeroizing<Vec<u8>> {
        &self.item
    }
}

pub fn otp_item(otp: &OtpUri) -> Result<Item, VaultError> {
    let title = otp
        .issuer()
        .filter(|issuer| !issuer.is_empty())
        .unwrap_or(otp.account());
    let invalid = |_| VaultError::InvalidField;
    let mut item = Item::new(ItemKind::Login, title).map_err(invalid)?;
    if !otp.account().is_empty() {
        item.push(Field::text("username", FieldKind::Text, otp.account()).map_err(invalid)?)
            .map_err(invalid)?;
    }
    item.push(Field::text("totp", FieldKind::Totp, &otp.to_uri()).map_err(invalid)?)
        .map_err(invalid)?;
    Ok(item)
}

impl Record {
    pub fn new(item: Item, now: u64) -> Self {
        Self {
            item,
            tags: Vec::new(),
            folder: None,
            favourite: None,
            order: 0,
            created: now,
            updated: now,
            trashed: None,
            history: Vec::new(),
            attachments: Vec::new(),
            dismissed: Vec::new(),
        }
    }

    pub(crate) fn from_merged(fields: crate::merge::Fields) -> Result<Self, VaultError> {
        let mut record = Self {
            item: Item::from_cbor(&fields.item).map_err(|_| VaultError::InvalidField)?,
            tags: fields.tags,
            folder: fields.folder,
            favourite: fields.favourite,
            order: fields.order,
            created: fields.created,
            updated: fields.updated,
            trashed: fields.trashed,
            history: fields.history,
            attachments: fields.attachments,
            dismissed: fields.dismissed,
        };
        record.fit_history()?;
        record.validate()?;
        Ok(record)
    }

    pub fn item(&self) -> &Item {
        &self.item
    }

    pub fn display_fields(&self) -> impl Iterator<Item = &Field> {
        self.item.fields().iter().filter(|field| {
            *self.item.kind() != ItemKind::Passkey || field.name() != PRIVATE_KEY_FIELD
        })
    }

    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    pub fn folder(&self) -> Option<ItemId> {
        self.folder
    }

    pub fn favourite(&self) -> Option<u64> {
        self.favourite
    }

    pub fn order(&self) -> u64 {
        self.order
    }

    pub fn created(&self) -> u64 {
        self.created
    }

    pub fn updated(&self) -> u64 {
        self.updated
    }

    pub fn trashed(&self) -> Option<u64> {
        self.trashed
    }

    pub fn history(&self) -> &[Revision] {
        &self.history
    }

    pub fn dismissed(&self) -> &[Dismissal] {
        &self.dismissed
    }

    pub fn attachments(&self) -> &[Attachment] {
        &self.attachments
    }

    pub fn attachment(&self, id: AttachmentId) -> Option<&Attachment> {
        self.attachments
            .iter()
            .find(|attachment| attachment.id() == id)
    }

    pub fn otp(&self) -> Option<OtpUri> {
        self.item
            .fields()
            .iter()
            .filter(|field| *field.kind() == FieldKind::Totp)
            .find_map(|field| field.as_text().and_then(|uri| OtpUri::parse(uri).ok()))
    }

    pub fn matches(&self, query: &str) -> bool {
        let matches = |text: &str| text.to_lowercase().contains(query);
        matches(self.item.title())
            || self.tags.iter().any(|tag| matches(tag))
            || self.item.fields().iter().any(|field| {
                let searchable = *field.kind() == FieldKind::Url
                    || (field.name() == "username" && !field.kind().is_concealed());
                searchable && field.as_text().is_some_and(matches)
            })
    }

    pub(crate) fn set_order(&mut self, order: u64) {
        self.order = order;
    }

    pub(crate) fn set_favourite(&mut self, favourite: Option<u64>) {
        self.favourite = favourite;
    }

    pub(crate) fn set_trashed(&mut self, trashed: Option<u64>) {
        self.trashed = trashed;
    }

    pub(crate) fn set_dismissed(&mut self, dismissed: Vec<Dismissal>) -> Result<(), VaultError> {
        self.dismissed = dismissed;
        self.validate()
    }

    pub(crate) fn touch(&mut self, now: u64) {
        self.updated = self.updated.max(now);
    }

    pub(crate) fn apply(&mut self, edit: RecordEdit, now: u64) -> Result<(), VaultError> {
        match edit {
            RecordEdit::Item(item) => {
                let previous = self.item_bytes()?;
                if *item.to_cbor().map_err(|_| VaultError::InvalidField)? == *previous {
                    return Ok(());
                }
                self.history.push(Revision::new(previous, now));
                self.item = item;
                self.fit_history()?;
            }
            RecordEdit::Tags(tags) => self.tags = tags,
            RecordEdit::Folder(folder) => self.folder = folder,
            RecordEdit::Attach(attachment) => {
                if self.attachments.len() >= MAX_ATTACHMENTS {
                    return Err(VaultError::TooLarge);
                }
                self.insert_attachment(attachment)?;
            }
            RecordEdit::Detach(id) => self.remove_attachment(id)?,
        }
        self.touch(now);
        self.validate()
    }

    pub(crate) fn add_attachment_copy(
        &mut self,
        attachment: Attachment,
        now: u64,
    ) -> Result<(), VaultError> {
        self.insert_attachment(attachment)?;
        self.touch(now);
        self.validate()
    }

    fn insert_attachment(&mut self, attachment: Attachment) -> Result<(), VaultError> {
        match self
            .attachments
            .binary_search_by_key(&attachment.id().0, |kept| kept.id().0)
        {
            Ok(_) => Err(VaultError::InvalidField),
            Err(index) => {
                self.attachments.insert(index, attachment);
                Ok(())
            }
        }
    }

    fn remove_attachment(&mut self, id: AttachmentId) -> Result<(), VaultError> {
        let index = self
            .attachments
            .iter()
            .position(|kept| kept.id() == id)
            .ok_or(VaultError::NotFound)?;
        self.attachments.remove(index);
        Ok(())
    }

    pub(crate) fn restore_revision(&mut self, index: usize, now: u64) -> Result<(), VaultError> {
        let item = self
            .history
            .get(index)
            .ok_or(VaultError::NotFound)?
            .item()?;
        self.apply(RecordEdit::Item(item), now)
    }

    pub(crate) fn duplicate(&self) -> Result<Self, VaultError> {
        Ok(Self {
            item: Item::from_cbor(&self.item_bytes()?).map_err(|_| VaultError::InvalidField)?,
            tags: self.tags.clone(),
            folder: self.folder,
            favourite: self.favourite,
            order: self.order,
            created: self.created,
            updated: self.updated,
            trashed: self.trashed,
            history: self.history.clone(),
            attachments: self.attachments.clone(),
            dismissed: self.dismissed.clone(),
        })
    }

    pub(crate) fn item_bytes(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.item.to_cbor().map_err(|_| VaultError::InvalidField)
    }

    fn fit_history(&mut self) -> Result<(), VaultError> {
        self.history.sort_by_key(Revision::saved);
        let excess = self.history.len().saturating_sub(MAX_HISTORY);
        self.history.drain(..excess);
        while self.encoded()?.len() > MAX_RECORD_LEN {
            if self.history.is_empty() {
                return Err(VaultError::TooLarge);
            }
            self.history.remove(0);
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), VaultError> {
        let valid = self.tags.len() <= MAX_LIST_LEN
            && self.tags.iter().all(|tag| is_valid_display_text(tag))
            && self.history.len() <= MAX_HISTORY
            && self.history.iter().all(|revision| revision.item().is_ok())
            && valid_set(&self.attachments)
            && valid_dismissals(&self.dismissed)
            && self.created <= self.updated;
        if valid {
            Ok(())
        } else {
            Err(VaultError::InvalidField)
        }
    }

    fn encoded(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let wire = WireRecord {
            item: SecretBytes(self.item_bytes()?),
            tags: self.tags.clone(),
            kind: ITEM_TYPE.to_owned(),
            order: self.order,
            folder: self.folder.map(|folder| ByteArray::new(folder.0)),
            created: self.created,
            history: self
                .history
                .iter()
                .map(|revision| WireRevision {
                    item: SecretBytes(revision.item.clone()),
                    saved: revision.saved,
                })
                .collect(),
            trashed: self.trashed,
            updated: self.updated,
            dismissed: self.dismissed.iter().map(WireDismissal::new).collect(),
            favourite: self.favourite,
            attachments: self.attachments.iter().map(Attachment::to_wire).collect(),
        };
        Ok(encode_secret(&wire, 1024))
    }

    pub(crate) fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let encoded = self.encoded()?;
        if encoded.len() > MAX_RECORD_LEN {
            return Err(VaultError::TooLarge);
        }
        Ok(encoded)
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireRecord = decode_canonical(bytes, MAX_RECORD_LEN)?;
        if wire.kind != ITEM_TYPE {
            return Err(VaultError::InvalidField);
        }
        let record = Self {
            item: Item::from_cbor(&wire.item.0).map_err(|_| VaultError::InvalidField)?,
            tags: wire.tags,
            folder: wire.folder.map(|folder| ItemId(folder.into_array())),
            favourite: wire.favourite,
            order: wire.order,
            created: wire.created,
            updated: wire.updated,
            trashed: wire.trashed,
            history: wire
                .history
                .into_iter()
                .map(|revision| Revision::new(revision.item.0, revision.saved))
                .collect(),
            attachments: wire
                .attachments
                .into_iter()
                .map(Attachment::from_wire)
                .collect::<Result<_, _>>()?,
            dismissed: wire
                .dismissed
                .iter()
                .map(WireDismissal::dismissal)
                .collect::<Result<_, _>>()?,
        };
        if !record.history.is_sorted_by_key(Revision::saved) {
            return Err(VaultError::InvalidField);
        }
        record.validate()?;
        Ok(record)
    }
}

#[derive(Serialize, Deserialize)]
struct WireRecord {
    item: SecretBytes,
    tags: Vec<String>,
    #[serde(rename = "type")]
    kind: String,
    order: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<ByteArray<ID_LEN>>,
    created: u64,
    history: Vec<WireRevision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trashed: Option<u64>,
    updated: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dismissed: Vec<WireDismissal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    favourite: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attachments: Vec<WireAttachment>,
}

#[derive(Serialize, Deserialize)]
struct WireRevision {
    item: SecretBytes,
    saved: u64,
}

#[derive(Serialize, Deserialize)]
struct WireDismissal {
    at: u64,
    check: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<ByteArray<FINGERPRINT_LEN>>,
}

impl WireDismissal {
    fn new(dismissal: &Dismissal) -> Self {
        Self {
            at: dismissal.at,
            check: dismissal.check.as_str().to_owned(),
            password: dismissal.password.map(ByteArray::new),
        }
    }

    fn dismissal(&self) -> Result<Dismissal, VaultError> {
        Ok(Dismissal {
            check: Check::parse(&self.check).ok_or(VaultError::InvalidField)?,
            at: self.at,
            password: self.password.map(|password| password.into_array()),
        })
    }
}

fn valid_dismissals(dismissed: &[Dismissal]) -> bool {
    dismissed
        .windows(2)
        .all(|pair| pair[0].check < pair[1].check)
}
