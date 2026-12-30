use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use zeroize::Zeroizing;

use crate::cbor::{SecretBytes, decode_prefix, encode_secret};
use crate::hlc::Hlc;
use crate::model::attachment::{Attachment, WireAttachment};
use crate::model::record::{MAX_HISTORY, Record, Revision};
use crate::store::WireSyncRecord;
use crate::{ID_LEN, ItemId, SyncRecord, Vault, VaultError};
use obsidian_model::UnknownFields;
use obsidian_security::{Check, Dismissal, FINGERPRINT_LEN};

pub(crate) const REMOTE_HLC_LIMIT_MS: u64 = 24 * 60 * 60 * 1000;

pub(crate) fn remote_hlc_accepted(hlc: Hlc, authenticated_ms: Option<u64>) -> bool {
    match authenticated_ms {
        Some(authenticated) => hlc.ms().saturating_sub(authenticated) <= REMOTE_HLC_LIMIT_MS,
        None => true,
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Fields {
    pub(crate) item: Zeroizing<Vec<u8>>,
    pub(crate) tags: Vec<String>,
    pub(crate) folder: Option<ItemId>,
    pub(crate) favourite: Option<u64>,
    pub(crate) order: u64,
    pub(crate) trashed: Option<u64>,
    pub(crate) history: Vec<Revision>,
    pub(crate) created: u64,
    pub(crate) updated: u64,
    pub(crate) attachments: Vec<Attachment>,
    pub(crate) dismissed: Vec<Dismissal>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct FieldClock {
    pub(crate) item: Hlc,
    pub(crate) tags: Hlc,
    pub(crate) folder: Hlc,
    pub(crate) favourite: Hlc,
    pub(crate) order: Hlc,
    pub(crate) trashed: Hlc,
}

impl FieldClock {
    pub(crate) fn changed_since(base: &LiveRecord, remote: &Fields, hlc: Hlc) -> Self {
        let pick = |same: bool, kept: Hlc| if same { kept } else { hlc };
        let (old, clock) = (&base.fields, &base.clock);
        Self {
            item: pick(old.item == remote.item, clock.item),
            tags: pick(old.tags == remote.tags, clock.tags),
            folder: pick(old.folder == remote.folder, clock.folder),
            favourite: pick(old.favourite == remote.favourite, clock.favourite),
            order: pick(old.order == remote.order, clock.order),
            trashed: pick(old.trashed == remote.trashed, clock.trashed),
        }
    }

    pub(crate) fn at(hlc: Hlc) -> Self {
        Self {
            item: hlc,
            tags: hlc,
            folder: hlc,
            favourite: hlc,
            order: hlc,
            trashed: hlc,
        }
    }

    fn stamps(&self) -> [Hlc; 6] {
        [
            self.item,
            self.tags,
            self.folder,
            self.favourite,
            self.order,
            self.trashed,
        ]
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct LiveRecord {
    pub(crate) fields: Fields,
    pub(crate) clock: FieldClock,
    pub(crate) version: u64,
}

impl LiveRecord {
    pub(crate) fn landed_at(&self, landed: (u64, Hlc), remote: Option<&Fields>) -> Self {
        let (version, landed) = landed;
        let mut base = self.clone();
        base.version = version;
        base.fields.attachments.clear();
        let (fields, clock) = (&mut base.fields, &mut base.clock);
        if let Some(remote) = remote {
            if clock.item > landed {
                let mut known = self.fields.history.iter().map(Revision::bytes);
                let landed_item = known.find(|known| **known == remote.item);
                fields.item = landed_item.cloned().unwrap_or_default();
            }
            if clock.tags > landed {
                fields.tags.clone_from(&remote.tags);
            }
            if clock.folder > landed {
                fields.folder = remote.folder;
            }
            if clock.favourite > landed {
                fields.favourite = remote.favourite;
            }
            if clock.order > landed {
                fields.order = remote.order;
            }
            if clock.trashed > landed {
                fields.trashed = remote.trashed;
            }
        }
        *clock = FieldClock {
            item: clock.item.min(landed),
            tags: clock.tags.min(landed),
            folder: clock.folder.min(landed),
            favourite: clock.favourite.min(landed),
            order: clock.order.min(landed),
            trashed: clock.trashed.min(landed),
        };
        base
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Presence {
    Live(Box<LiveRecord>),
    Deleted,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VaultMeta {
    pub(crate) name: String,
    pub(crate) order: u64,
    pub(crate) unknown: UnknownFields,
    pub(crate) hlc: Hlc,
}

impl VaultMeta {
    pub(crate) fn of(vault: &Vault, hlc: Hlc) -> Self {
        Self {
            name: vault.name().to_owned(),
            order: vault.order(),
            unknown: vault.unknown().clone(),
            hlc,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct OutboxItem {
    pub(crate) base: Option<LiveRecord>,
    pub(crate) local: Presence,
    pub(crate) sent: Sent,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Sent {
    pub(crate) version: Option<u64>,
    pub(crate) copy: Option<LiveRecord>,
    pub(crate) earlier: Vec<LiveRecord>,
}

impl Sent {
    pub(crate) fn copies(&self) -> impl Iterator<Item = &LiveRecord> {
        self.earlier.iter().chain(&self.copy)
    }

    pub(crate) fn landed(&self, version: u64) -> Option<&LiveRecord> {
        self.copies().find(|copy| copy.version == version)
    }

    pub(crate) fn forget_until(&mut self, confirmed: u64) {
        self.earlier.retain(|copy| copy.version > confirmed);
        self.copy.take_if(|copy| copy.version <= confirmed);
    }
}

impl OutboxItem {
    pub(crate) fn sent_before_edit(&self) -> Sent {
        let mut sent = self.sent.clone();
        if let Presence::Live(local) = &self.local
            && Some(local.version) == sent.version
        {
            sent.earlier.extend(sent.copy.replace((**local).clone()));
        }
        sent
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FlagKind {
    ItemConflict,
    Revived,
    VaultItemsMoved,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct MergeFlag {
    pub(crate) item: ItemId,
    pub(crate) kind: FlagKind,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Rebased {
    pub(crate) entries: BTreeMap<ItemId, Presence>,
    pub(crate) meta: VaultMeta,
    pub(crate) flags: Vec<MergeFlag>,
}

pub(crate) struct MetaSides<'a> {
    pub(crate) base: &'a VaultMeta,
    pub(crate) local: &'a VaultMeta,
    pub(crate) remote: &'a VaultMeta,
    pub(crate) labels: &'a [String],
}

struct MergeCtx<'a> {
    folders: &'a BTreeSet<ItemId>,
    authenticated_ms: Option<u64>,
    flags: &'a mut Vec<MergeFlag>,
}

pub(crate) fn rebase(
    outbox: &BTreeMap<ItemId, OutboxItem>,
    snapshot: &BTreeMap<ItemId, Presence>,
    folders: &BTreeSet<ItemId>,
    metas: MetaSides<'_>,
    authenticated_ms: Option<u64>,
) -> Rebased {
    let mut flags = Vec::new();
    let mut ids = BTreeSet::new();
    ids.extend(snapshot.keys().copied());
    ids.extend(outbox.keys().copied());
    let mut entries = BTreeMap::new();
    for id in ids {
        if let Some(item) = outbox.get(&id) {
            entries.insert(
                id,
                merge_presence(
                    id,
                    item.base.as_ref(),
                    &item.local,
                    snapshot.get(&id),
                    &mut MergeCtx {
                        folders,
                        authenticated_ms,
                        flags: &mut flags,
                    },
                ),
            );
        } else if let Some(remote) = snapshot.get(&id) {
            entries.insert(id, remote.clone());
        }
    }
    for presence in entries.values_mut() {
        if let Presence::Live(entry) = presence {
            entry.fields.folder = entry
                .fields
                .folder
                .filter(|folder| folders.contains(folder));
        }
    }
    Rebased {
        entries,
        meta: merge_meta(metas, authenticated_ms),
        flags,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn rerun_vault_delete(
    entries: &[LiveRecord],
    now: u64,
) -> (Vec<LiveRecord>, Option<FlagKind>) {
    let flagged = (!entries.is_empty()).then_some(FlagKind::VaultItemsMoved);
    let moved = entries
        .iter()
        .map(|entry| {
            let mut copy = entry.clone();
            copy.fields.folder = None;
            if copy.fields.trashed.is_none() {
                copy.fields.trashed = Some(now);
            }
            copy
        })
        .collect();
    (moved, flagged)
}

fn merge_meta(metas: MetaSides<'_>, authenticated_ms: Option<u64>) -> VaultMeta {
    let MetaSides {
        base,
        local,
        remote,
        labels,
    } = metas;
    let unchanged = |meta: &VaultMeta| (&meta.name, meta.order) == (&base.name, base.order);
    let mut merged = if !unchanged(local) && unchanged(remote) {
        local.clone()
    } else if remote_hlc_accepted(remote.hlc, authenticated_ms)
        && (remote.hlc > local.hlc || (unchanged(local) && !unchanged(remote)))
    {
        remote.clone()
    } else if local.hlc >= base.hlc || !unchanged(local) {
        local.clone()
    } else {
        base.clone()
    };
    let newer = remote.hlc > local.hlc;
    merged.unknown = if remote_hlc_accepted(remote.hlc, authenticated_ms) {
        let merged_without = |dropped: &[String]| {
            let without = |side: &VaultMeta| {
                let mut dropped = dropped.iter();
                dropped.try_fold(side.unknown.clone(), |fields, key| {
                    fields.with_text(key, None)
                })
            };
            UnknownFields::merged(&base.unknown, &without(local)?, &without(remote)?, newer)
        };
        (0..=labels.len())
            .find_map(|count| merged_without(&labels[..count]).ok())
            .unwrap_or_else(|| if newer { remote } else { local }.unknown.clone())
    } else {
        local.unknown.clone()
    };
    merged
}

fn merge_presence(
    item: ItemId,
    base: Option<&LiveRecord>,
    local: &Presence,
    remote: Option<&Presence>,
    ctx: &mut MergeCtx<'_>,
) -> Presence {
    let mut revive = |side: &LiveRecord| {
        if user_edit(base, side) {
            ctx.flags.push(MergeFlag {
                item,
                kind: FlagKind::Revived,
            });
            Presence::Live(Box::new(side.clone()))
        } else {
            Presence::Deleted
        }
    };
    match (local, remote) {
        (Presence::Live(local_entry), None) if base.is_none() => {
            Presence::Live(local_entry.clone())
        }
        (Presence::Live(local_entry), None | Some(Presence::Deleted)) => revive(local_entry),
        (Presence::Deleted, None | Some(Presence::Deleted)) => Presence::Deleted,
        (Presence::Deleted, Some(Presence::Live(remote_entry))) => revive(remote_entry),
        (Presence::Live(local_entry), Some(Presence::Live(remote_entry))) => {
            merge_live(item, base, local_entry, remote_entry, ctx)
        }
    }
}

fn merge_live(
    item: ItemId,
    base: Option<&LiveRecord>,
    local: &LiveRecord,
    remote: &LiveRecord,
    ctx: &mut MergeCtx<'_>,
) -> Presence {
    let authenticated_ms = ctx.authenticated_ms;
    let mut fields = local.fields.clone();
    let mut clock = local.clock;

    let content = three_way(
        base.map(|entry| &entry.fields.item),
        &local.fields.item,
        local.clock.item,
        &remote.fields.item,
        remote.clock.item,
        authenticated_ms,
    );
    fields.item = content.value;
    clock.item = content.hlc;

    let mut history = local.fields.history.clone();
    if remote_hlc_accepted(remote.clock.item, authenticated_ms) {
        history.extend(remote.fields.history.iter().cloned());
    }
    if let Some((loser, hlc)) = content.loser {
        ctx.flags.push(MergeFlag {
            item,
            kind: FlagKind::ItemConflict,
        });
        history.push(Revision::new(loser, hlc.ms() / 1000));
    }
    fields.history = merge_history(history);

    let tags = three_way(
        base.map(|entry| &entry.fields.tags),
        &local.fields.tags,
        local.clock.tags,
        &remote.fields.tags,
        remote.clock.tags,
        authenticated_ms,
    );
    fields.tags = tags.value;
    clock.tags = tags.hlc;

    let existing = |folder: Option<ItemId>| folder.filter(|folder| ctx.folders.contains(folder));
    let base_folder = base.map(|record| existing(record.fields.folder));
    let folder = pick_scalar(
        base_folder.as_ref(),
        (&existing(local.fields.folder), local.clock.folder),
        (&existing(remote.fields.folder), remote.clock.folder),
        authenticated_ms,
    );
    fields.folder = folder.0;
    clock.folder = folder.1;

    let favourite = pick_scalar(
        base.map(|record| &record.fields.favourite),
        (&local.fields.favourite, local.clock.favourite),
        (&remote.fields.favourite, remote.clock.favourite),
        authenticated_ms,
    );
    fields.favourite = favourite.0;
    clock.favourite = favourite.1;

    let order = pick_scalar(
        base.map(|record| &record.fields.order),
        (&local.fields.order, local.clock.order),
        (&remote.fields.order, remote.clock.order),
        authenticated_ms,
    );
    fields.order = order.0;
    clock.order = order.1;

    let trashed = pick_scalar(
        base.map(|record| &record.fields.trashed),
        (&local.fields.trashed, local.clock.trashed),
        (&remote.fields.trashed, remote.clock.trashed),
        authenticated_ms,
    );
    fields.trashed = trashed.0;
    clock.trashed = trashed.1;

    fields.attachments = merge_attachments(
        base.map_or(&[][..], |entry| &entry.fields.attachments),
        &local.fields.attachments,
        &remote.fields.attachments,
    );
    fields.dismissed =
        obsidian_security::dismiss::merge(&local.fields.dismissed, &remote.fields.dismissed);
    fields.created = base.map_or(local.fields.created, |entry| entry.fields.created);
    fields.updated = local.fields.updated.max(remote.fields.updated);

    Presence::Live(Box::new(LiveRecord {
        fields,
        clock,
        version: local.version.max(remote.version),
    }))
}

fn merge_attachments(
    base: &[Attachment],
    local: &[Attachment],
    remote: &[Attachment],
) -> Vec<Attachment> {
    let in_set = |set: &[Attachment], attachment: &Attachment| {
        set.iter().any(|kept| kept.id() == attachment.id())
    };
    let mut merged = BTreeMap::new();
    for (side, other) in [(remote, local), (local, remote)] {
        for attachment in side {
            if in_set(other, attachment) || !in_set(base, attachment) {
                merged.insert(attachment.id().0, attachment.clone());
            }
        }
    }
    merged.into_values().collect()
}

fn merge_history(mut history: Vec<Revision>) -> Vec<Revision> {
    history.sort_by(|left, right| {
        left.saved()
            .cmp(&right.saved())
            .then_with(|| left.bytes().as_slice().cmp(right.bytes().as_slice()))
    });
    history.dedup();
    let excess = history.len().saturating_sub(MAX_HISTORY);
    history.drain(..excess);
    history
}

struct Picked<T> {
    value: T,
    hlc: Hlc,
    loser: Option<(T, Hlc)>,
}

fn three_way<T: Clone + PartialEq>(
    base: Option<&T>,
    local: &T,
    local_hlc: Hlc,
    remote: &T,
    remote_hlc: Hlc,
    authenticated_ms: Option<u64>,
) -> Picked<T> {
    let remote_ok = remote_hlc_accepted(remote_hlc, authenticated_ms);
    let local_changed = base.is_none_or(|base| local != base);
    let remote_changed = remote_ok && base.is_none_or(|base| remote != base);
    match (local_changed, remote_changed) {
        (false, false) => {
            let (_, hlc) = higher(local, local_hlc, local, remote_hlc, authenticated_ms);
            Picked {
                value: local.clone(),
                hlc,
                loser: None,
            }
        }
        (true, false) => Picked {
            value: local.clone(),
            hlc: local_hlc,
            loser: None,
        },
        (false, true) => Picked {
            value: remote.clone(),
            hlc: remote_hlc,
            loser: None,
        },
        (true, true) if local == remote => {
            let (_, hlc) = higher(local, local_hlc, remote, remote_hlc, authenticated_ms);
            Picked {
                value: local.clone(),
                hlc,
                loser: None,
            }
        }
        (true, true) => {
            if remote_hlc > local_hlc {
                Picked {
                    value: remote.clone(),
                    hlc: remote_hlc,
                    loser: Some((local.clone(), local_hlc)),
                }
            } else {
                Picked {
                    value: local.clone(),
                    hlc: local_hlc,
                    loser: Some((remote.clone(), remote_hlc)),
                }
            }
        }
    }
}

fn pick_scalar<T: Clone + PartialEq>(
    base: Option<&T>,
    local: (&T, Hlc),
    remote: (&T, Hlc),
    authenticated_ms: Option<u64>,
) -> (T, Hlc) {
    match base {
        Some(base) => {
            let picked = three_way(
                Some(base),
                local.0,
                local.1,
                remote.0,
                remote.1,
                authenticated_ms,
            );
            (picked.value, picked.hlc)
        }
        None => {
            let (value, hlc) = higher(local.0, local.1, remote.0, remote.1, authenticated_ms);
            (value.clone(), hlc)
        }
    }
}

fn higher<'a, T>(
    local: &'a T,
    local_hlc: Hlc,
    remote: &'a T,
    remote_hlc: Hlc,
    authenticated_ms: Option<u64>,
) -> (&'a T, Hlc) {
    if remote_hlc_accepted(remote_hlc, authenticated_ms) && remote_hlc > local_hlc {
        (remote, remote_hlc)
    } else {
        (local, local_hlc)
    }
}

fn user_edit(base: Option<&LiveRecord>, side: &LiveRecord) -> bool {
    let Some(base) = base else {
        return true;
    };
    !same_user_fields(&base.fields, &side.fields)
        || side
            .clock
            .stamps()
            .iter()
            .zip(base.clock.stamps())
            .any(|(side, base)| *side > base)
}

fn same_user_fields(left: &Fields, right: &Fields) -> bool {
    content_matches(left, right) == [true; 4]
        && left.folder == right.folder
        && left.order == right.order
        && left.trashed == right.trashed
}

pub(crate) fn content_matches(left: &Fields, right: &Fields) -> [bool; 4] {
    [
        left.item == right.item,
        left.tags == right.tags,
        left.favourite == right.favourite,
        left.attachments == right.attachments,
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetaDelta {
    pub(crate) base: VaultMeta,
    pub(crate) local: VaultMeta,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct VaultOutbox {
    pub(crate) items: BTreeMap<ItemId, OutboxItem>,
    pub(crate) meta: Option<MetaDelta>,
    pub(crate) delete_vault: bool,
    pub(crate) sent_push: Option<SentPush>,
    pub(crate) sent_until: Option<u64>,
}

impl VaultOutbox {
    pub(crate) fn holds_too_many_copies(&self) -> bool {
        let mut changed = self
            .items
            .values()
            .filter(|item| {
                matches!(&item.local, Presence::Live(local) if Some(local.version) != item.sent.version)
            })
            .peekable();
        let copies = self.items.values().flat_map(|item| item.sent.copies());
        changed.peek().is_some()
            && (changed.any(|item| item.sent.copies().count() >= MAX_SENT_COPIES)
                || encode_secret(&copies.map(WireLive::from_live).collect::<Vec<_>>(), 0).len()
                    > MAX_SENT_COPIES_LEN)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SentPush {
    pub(crate) hash: crate::Hash,
    pub(crate) records: Vec<SyncRecord>,
    pub(crate) since: u64,
    pub(crate) until: u64,
    pub(crate) refused: bool,
}

pub(crate) const OUTBOX_LIMIT: usize = 128 * 1024 * 1024;
pub(crate) const MAX_SENT_COPIES: usize = 8;
pub(crate) const MAX_SENT_COPIES_LEN: usize = 16 * 1024 * 1024;

pub(crate) fn live_from_record(
    record: &Record,
    version: u64,
    clock: FieldClock,
) -> Result<LiveRecord, VaultError> {
    Ok(LiveRecord {
        fields: Fields {
            item: record.item_bytes()?,
            tags: record.tags().to_vec(),
            folder: record.folder(),
            favourite: record.favourite(),
            order: record.order(),
            trashed: record.trashed(),
            history: record.history().to_vec(),
            created: record.created(),
            updated: record.updated(),
            attachments: record.attachments().to_vec(),
            dismissed: record.dismissed().to_vec(),
        },
        clock,
        version,
    })
}

pub(crate) fn stamp_edit(
    before: &LiveRecord,
    after: &Record,
    version: u64,
    hlc: Hlc,
) -> Result<LiveRecord, VaultError> {
    let mut live = live_from_record(after, version, before.clock)?;
    let previous = &before.fields;
    let next = &live.fields;
    if previous.item != next.item {
        live.clock.item = hlc;
    }
    if previous.tags != next.tags {
        live.clock.tags = hlc;
    }
    if previous.folder != next.folder {
        live.clock.folder = hlc;
    }
    if previous.favourite != next.favourite {
        live.clock.favourite = hlc;
    }
    if previous.order != next.order {
        live.clock.order = hlc;
    }
    if previous.trashed != next.trashed {
        live.clock.trashed = hlc;
    }
    Ok(live)
}

pub(crate) fn vault_outbox_to_cbor(outbox: &VaultOutbox) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    outbox_within(outbox, OUTBOX_LIMIT)
}

fn outbox_within(outbox: &VaultOutbox, limit: usize) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut wire = WireVaultOutbox::from_outbox(outbox);
    let mut bytes = encode_secret(&wire, 0);
    if bytes.len() > limit {
        for item in &mut wire.items {
            item.sent = None;
            item.sent_version = None;
            item.earlier.clear();
        }
        bytes = encode_secret(&wire, 0);
    }
    if bytes.len() > limit && wire.sent_push.take().is_some() {
        bytes = encode_secret(&wire, 0);
    }
    if bytes.len() > limit {
        return Err(VaultError::TooLarge);
    }
    Ok(bytes)
}

pub(crate) fn vault_outbox_from_cbor(bytes: &[u8]) -> Result<VaultOutbox, VaultError> {
    let wire: WireVaultOutbox = decode_prefix(bytes, OUTBOX_LIMIT)?;
    wire.into_outbox()
}

#[derive(Serialize, Deserialize)]
struct WireVaultOutbox {
    delete_vault: bool,
    items: Vec<WireItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    meta: Option<WireMetaDelta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sent_push: Option<WireSentPush>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sent_until: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct WireSentPush {
    hash: ByteArray<32>,
    records: Vec<WireSyncRecord>,
    refused: bool,
    since: u64,
    until: u64,
}

#[derive(Serialize, Deserialize)]
struct WireItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    base: Option<WireLive>,
    deleted: bool,
    item: ByteArray<ID_LEN>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local: Option<WireLive>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sent: Option<WireLive>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sent_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    earlier: Vec<WireLive>,
}

#[derive(Serialize, Deserialize)]
struct WireLive {
    clocks: Vec<WireStamp>,
    created: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    favourite: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<ByteArray<ID_LEN>>,
    history: Vec<WireRevision>,
    item: SecretBytes,
    order: u64,
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trashed: Option<u64>,
    updated: u64,
    version: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attachments: Vec<WireAttachment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dismissed: Vec<WireDismissal>,
}

#[derive(Serialize, Deserialize)]
struct WireDismissal {
    at: u64,
    check: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<ByteArray<FINGERPRINT_LEN>>,
}

#[derive(Serialize, Deserialize)]
struct WireRevision {
    item: SecretBytes,
    saved: u64,
}

#[derive(Serialize, Deserialize)]
struct WireStamp {
    device: ByteArray<ID_LEN>,
    logical: u32,
    ms: u64,
}

#[derive(Serialize, Deserialize)]
struct WireMetaDelta {
    base_device: ByteArray<ID_LEN>,
    base_logical: u32,
    base_ms: u64,
    base_name: String,
    base_order: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    base_unknown: Option<SecretBytes>,
    local_device: ByteArray<ID_LEN>,
    local_logical: u32,
    local_ms: u64,
    local_name: String,
    local_order: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_unknown: Option<SecretBytes>,
}

fn unknown_to_wire(unknown: &UnknownFields) -> Option<SecretBytes> {
    (!unknown.is_empty()).then(|| SecretBytes(unknown.to_cbor()))
}

fn unknown_from_wire(wire: Option<SecretBytes>) -> Result<UnknownFields, VaultError> {
    Ok(match wire {
        Some(bytes) => UnknownFields::from_cbor(&bytes.0)?,
        None => UnknownFields::default(),
    })
}

impl WireStamp {
    fn from_hlc(hlc: Hlc) -> Self {
        let wire = hlc.wire();
        Self {
            device: wire.device,
            logical: u32::try_from(wire.logical).unwrap_or(u32::MAX),
            ms: wire.ms,
        }
    }

    fn hlc(&self) -> Result<Hlc, VaultError> {
        Hlc::from_wire(crate::hlc::WireHlc {
            ms: self.ms,
            device: self.device,
            logical: u64::from(self.logical),
        })
    }
}

impl WireVaultOutbox {
    fn from_outbox(outbox: &VaultOutbox) -> Self {
        Self {
            delete_vault: outbox.delete_vault,
            items: outbox
                .items
                .iter()
                .map(|(item, slot)| WireItem::from_item(*item, slot))
                .collect(),
            meta: outbox.meta.as_ref().map(WireMetaDelta::from_delta),
            sent_push: outbox.sent_push.as_ref().map(WireSentPush::from_sent),
            sent_until: outbox.sent_until,
        }
    }

    fn into_outbox(self) -> Result<VaultOutbox, VaultError> {
        let mut items = BTreeMap::new();
        for item in self.items {
            let (id, slot) = item.into_item()?;
            if items.insert(id, slot).is_some() {
                return Err(VaultError::InvalidField);
            }
        }
        Ok(VaultOutbox {
            items,
            meta: self.meta.map(WireMetaDelta::into_delta).transpose()?,
            delete_vault: self.delete_vault,
            sent_push: self.sent_push.map(WireSentPush::into_sent),
            sent_until: self.sent_until,
        })
    }
}

impl WireSentPush {
    fn from_sent(sent: &SentPush) -> Self {
        Self {
            hash: ByteArray::new(sent.hash),
            records: sent.records.iter().map(WireSyncRecord::from).collect(),
            refused: sent.refused,
            since: sent.since,
            until: sent.until,
        }
    }

    fn into_sent(self) -> SentPush {
        SentPush {
            hash: self.hash.into_array(),
            records: self.records.into_iter().map(SyncRecord::from).collect(),
            since: self.since,
            until: self.until,
            refused: self.refused,
        }
    }
}

impl WireItem {
    fn from_item(item: ItemId, slot: &OutboxItem) -> Self {
        let local = match &slot.local {
            Presence::Deleted => None,
            Presence::Live(entry) => Some(WireLive::from_live(entry)),
        };
        Self {
            base: slot.base.as_ref().map(WireLive::from_live),
            deleted: local.is_none(),
            item: ByteArray::new(item.0),
            local,
            sent: slot.sent.copy.as_ref().map(WireLive::from_live),
            sent_version: slot.sent.version,
            earlier: slot.sent.earlier.iter().map(WireLive::from_live).collect(),
        }
    }

    fn into_item(self) -> Result<(ItemId, OutboxItem), VaultError> {
        let local = match (self.deleted, self.local) {
            (true, None) => Presence::Deleted,
            (false, Some(local)) => Presence::Live(Box::new(local.into_live()?)),
            _ => return Err(VaultError::Malformed),
        };
        Ok((
            ItemId(self.item.into_array()),
            OutboxItem {
                base: self.base.map(WireLive::into_live).transpose()?,
                local,
                sent: Sent {
                    version: self.sent_version,
                    copy: self.sent.map(WireLive::into_live).transpose()?,
                    earlier: self
                        .earlier
                        .into_iter()
                        .map(WireLive::into_live)
                        .collect::<Result<_, _>>()?,
                },
            },
        ))
    }
}

impl WireLive {
    fn from_live(entry: &LiveRecord) -> Self {
        Self {
            clocks: entry
                .clock
                .stamps()
                .into_iter()
                .map(WireStamp::from_hlc)
                .collect(),
            created: entry.fields.created,
            favourite: entry.fields.favourite,
            folder: entry.fields.folder.map(|folder| ByteArray::new(folder.0)),
            history: entry
                .fields
                .history
                .iter()
                .map(|revision| WireRevision {
                    item: SecretBytes(revision.bytes().clone()),
                    saved: revision.saved(),
                })
                .collect(),
            item: SecretBytes(entry.fields.item.clone()),
            order: entry.fields.order,
            tags: entry.fields.tags.clone(),
            trashed: entry.fields.trashed,
            updated: entry.fields.updated,
            version: entry.version,
            attachments: entry
                .fields
                .attachments
                .iter()
                .map(Attachment::to_wire)
                .collect(),
            dismissed: entry
                .fields
                .dismissed
                .iter()
                .map(|dismissal| WireDismissal {
                    at: dismissal.at,
                    check: dismissal.check.as_str().to_owned(),
                    password: dismissal.password.map(ByteArray::new),
                })
                .collect(),
        }
    }

    fn into_live(self) -> Result<LiveRecord, VaultError> {
        let stamps = self
            .clocks
            .iter()
            .map(WireStamp::hlc)
            .collect::<Result<Vec<_>, _>>()?;
        let [item, tags, folder, favourite, order, trashed] = stamps[..] else {
            return Err(VaultError::Malformed);
        };
        Ok(LiveRecord {
            fields: Fields {
                item: self.item.0,
                tags: self.tags,
                folder: self.folder.map(|folder| ItemId(folder.into_array())),
                favourite: self.favourite,
                order: self.order,
                trashed: self.trashed,
                history: self
                    .history
                    .into_iter()
                    .map(|revision| Revision::new(revision.item.0, revision.saved))
                    .collect(),
                created: self.created,
                updated: self.updated,
                attachments: self
                    .attachments
                    .into_iter()
                    .map(Attachment::from_wire)
                    .collect::<Result<_, _>>()?,
                dismissed: self
                    .dismissed
                    .iter()
                    .map(|wire| {
                        Ok(Dismissal {
                            check: Check::parse(&wire.check).ok_or(VaultError::InvalidField)?,
                            at: wire.at,
                            password: wire.password.map(|password| password.into_array()),
                        })
                    })
                    .collect::<Result<_, VaultError>>()?,
            },
            clock: FieldClock {
                item,
                tags,
                folder,
                favourite,
                order,
                trashed,
            },
            version: self.version,
        })
    }
}

impl WireMetaDelta {
    fn from_delta(delta: &MetaDelta) -> Self {
        let base = WireStamp::from_hlc(delta.base.hlc);
        let local = WireStamp::from_hlc(delta.local.hlc);
        Self {
            base_device: base.device,
            base_logical: base.logical,
            base_ms: base.ms,
            base_name: delta.base.name.clone(),
            base_order: delta.base.order,
            base_unknown: unknown_to_wire(&delta.base.unknown),
            local_device: local.device,
            local_logical: local.logical,
            local_ms: local.ms,
            local_name: delta.local.name.clone(),
            local_order: delta.local.order,
            local_unknown: unknown_to_wire(&delta.local.unknown),
        }
    }

    fn into_delta(self) -> Result<MetaDelta, VaultError> {
        Ok(MetaDelta {
            base: VaultMeta {
                name: self.base_name,
                order: self.base_order,
                unknown: unknown_from_wire(self.base_unknown)?,
                hlc: WireStamp {
                    device: self.base_device,
                    logical: self.base_logical,
                    ms: self.base_ms,
                }
                .hlc()?,
            },
            local: VaultMeta {
                name: self.local_name,
                order: self.local_order,
                unknown: unknown_from_wire(self.local_unknown)?,
                hlc: WireStamp {
                    device: self.local_device,
                    logical: self.local_logical,
                    ms: self.local_ms,
                }
                .hlc()?,
            },
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::SyncRecordState;
    use crate::{DeviceId, ID_LEN};
    use obsidian_model::{Item, ItemKind};
    use proptest::prelude::*;

    const FIRST: ItemId = ItemId([0x10; ID_LEN]);
    const SECOND: ItemId = ItemId([0x20; ID_LEN]);
    const FOLDER: ItemId = ItemId([0x30; ID_LEN]);
    const MISSING_FOLDER: ItemId = ItemId([0x31; ID_LEN]);

    fn device(byte: u8) -> DeviceId {
        DeviceId([byte; ID_LEN])
    }

    fn hlc(ms: u64, byte: u8) -> Hlc {
        Hlc::new(ms, 0, device(byte))
    }

    fn content(title: &str) -> Zeroizing<Vec<u8>> {
        Item::new(ItemKind::Login, title)
            .unwrap()
            .to_cbor()
            .unwrap()
    }

    fn entry(title: &str, stamp: Hlc) -> LiveRecord {
        LiveRecord {
            fields: Fields {
                item: content(title),
                tags: Vec::new(),
                folder: None,
                favourite: None,
                order: 0,
                trashed: None,
                history: Vec::new(),
                created: 10,
                updated: 10,
                attachments: Vec::new(),
                dismissed: Vec::new(),
            },
            clock: FieldClock::at(stamp),
            version: 1,
        }
    }

    fn live(title: &str, stamp: Hlc) -> Presence {
        Presence::Live(Box::new(entry(title, stamp)))
    }

    fn meta(name: &str, order: u64, stamp: Hlc) -> VaultMeta {
        VaultMeta {
            name: name.to_owned(),
            order,
            unknown: UnknownFields::default(),
            hlc: stamp,
        }
    }

    fn icon(value: u8) -> UnknownFields {
        UnknownFields::from_cbor(&[b"\xa1\x64icon".as_slice(), &[value]].concat()).unwrap()
    }

    fn with_icon(meta: VaultMeta, value: u8) -> VaultMeta {
        VaultMeta {
            unknown: icon(value),
            ..meta
        }
    }

    #[test]
    fn unknown_vault_fields_merge_apart_from_the_name() {
        let base = with_icon(meta("Work", 1, hlc(10, 1)), 1);
        let merge = |local: &VaultMeta, remote: &VaultMeta, auth| {
            let sides = MetaSides {
                base: &base,
                local,
                remote,
                labels: &[],
            };
            let merged = merge_meta(sides, auth);
            (merged.name, merged.unknown)
        };
        let renamed = with_icon(meta("Local", 1, hlc(30, 1)), 1);
        let recolored = with_icon(meta("Work", 1, hlc(20, 2)), 2);
        let both = ("Local".to_owned(), icon(2));
        assert_eq!(merge(&renamed, &recolored, None), both);
        assert_eq!(merge(&recolored, &renamed, None), both);
        let later = with_icon(meta("Work", 1, hlc(40, 2)), 3);
        assert_eq!(merge(&renamed, &later, None).1, icon(3));
        assert_eq!(merge(&recolored, &later, None).1, icon(3));
        assert_eq!(merge(&later, &recolored, None).1, icon(3));
        let cleared = meta("Work", 1, hlc(50, 2));
        assert!(merge(&renamed, &cleared, None).1.is_empty());
        let future = with_icon(meta("Work", 1, hlc(REMOTE_HLC_LIMIT_MS + 2, 2)), 4);
        assert_eq!(merge(&renamed, &future, Some(1)).1, icon(1));
    }

    #[test]
    fn unknown_vault_fields_survive_the_outbox_and_add_no_bytes_when_absent() {
        let outbox = |base: VaultMeta, local: VaultMeta| VaultOutbox {
            meta: Some(MetaDelta { base, local }),
            ..VaultOutbox::default()
        };
        let plain = outbox(meta("Work", 1, hlc(10, 1)), meta("Local", 1, hlc(20, 1)));
        let bytes = vault_outbox_to_cbor(&plain).unwrap();
        assert!(!bytes.windows(7).any(|window| window == b"unknown"));
        assert!(vault_outbox_from_cbor(&bytes).unwrap() == plain);
        let extended = outbox(
            with_icon(meta("Work", 1, hlc(10, 1)), 1),
            with_icon(meta("Local", 1, hlc(20, 1)), 2),
        );
        let bytes = vault_outbox_to_cbor(&extended).unwrap();
        assert!(vault_outbox_from_cbor(&bytes).unwrap() == extended);
    }

    fn merge_one(
        base: Option<&LiveRecord>,
        local: &Presence,
        remote: Option<&Presence>,
        auth: Option<u64>,
    ) -> Rebased {
        let base_meta = meta("Personal", 0, hlc(1, 1));
        rebase(
            &BTreeMap::from([(
                FIRST,
                OutboxItem {
                    base: base.cloned(),
                    local: local.clone(),
                    sent: Sent::default(),
                },
            )]),
            &remote
                .map(|remote| BTreeMap::from([(FIRST, remote.clone())]))
                .unwrap_or_default(),
            &BTreeSet::from([FOLDER]),
            MetaSides {
                base: &base_meta,
                local: &base_meta,
                remote: &base_meta,
                labels: &[],
            },
            auth,
        )
    }

    fn merged(rebased: &Rebased) -> &LiveRecord {
        match &rebased.entries[&FIRST] {
            Presence::Live(entry) => entry,
            Presence::Deleted => panic!("item dropped"),
        }
    }

    #[test]
    fn a_remote_hlc_twenty_five_hours_ahead_never_wins() {
        let authenticated = 1_700_000_000_000;
        let ahead = authenticated + 25 * 60 * 60 * 1000;
        assert!(!remote_hlc_accepted(hlc(ahead, 2), Some(authenticated)));
        assert!(remote_hlc_accepted(
            hlc(authenticated + REMOTE_HLC_LIMIT_MS, 2),
            Some(authenticated)
        ));
        let base = entry("GitHub", hlc(authenticated, 1));
        let mut remote = entry("Planted", hlc(ahead, 2));
        remote.fields.tags = vec!["planted".to_owned()];
        remote.fields.history = vec![Revision::new(content("Old"), 1)];
        let rebased = merge_one(
            Some(&base),
            &Presence::Live(Box::new(base.clone())),
            Some(&Presence::Live(Box::new(remote))),
            Some(authenticated),
        );
        let entry = merged(&rebased);
        assert_eq!(entry.fields.item, content("GitHub"));
        assert!(entry.fields.tags.is_empty());
        assert!(entry.fields.history.is_empty());
    }

    #[test]
    fn an_item_edited_on_both_sides_keeps_the_newer_and_the_other_in_history() {
        let base = entry("GitHub", hlc(10, 1));
        let mut local = base.clone();
        local.fields.item = content("GitHub work");
        local.clock.item = hlc(20, 1);
        let mut remote = base.clone();
        remote.fields.item = content("GitHub home");
        remote.clock.item = hlc(30, 2);
        let rebased = merge_one(
            Some(&base),
            &Presence::Live(Box::new(local.clone())),
            Some(&Presence::Live(Box::new(remote.clone()))),
            None,
        );
        let entry = merged(&rebased);
        assert_eq!(entry.fields.item, content("GitHub home"));
        assert_eq!(entry.fields.history.len(), 1);
        assert_eq!(*entry.fields.history[0].bytes(), content("GitHub work"));
        assert!(
            rebased
                .flags
                .iter()
                .any(|flag| flag.kind == FlagKind::ItemConflict)
        );
        let swapped = merge_one(
            Some(&base),
            &Presence::Live(Box::new(remote)),
            Some(&Presence::Live(Box::new(local))),
            None,
        );
        assert_eq!(merged(&swapped).fields, entry.fields);
    }

    fn attached(byte: u8) -> Attachment {
        Attachment::from_parts(
            obsidian_model::AttachmentId([byte; ID_LEN]),
            [byte; 32],
            [byte; obsidian_crypto::STREAM_NONCE_LEN],
            "file.bin",
            u64::from(byte),
            [0; 32],
        )
    }

    #[test]
    fn attachments_merge_add_wins_per_id_even_when_the_item_content_conflicts() {
        let mut base = entry("GitHub", hlc(10, 1));
        base.fields.attachments = vec![attached(1), attached(2)];
        let mut local = base.clone();
        local.fields.item = content("GitHub work");
        local.clock.item = hlc(20, 1);
        local.fields.attachments = vec![attached(1), attached(3)];
        let mut remote = base.clone();
        remote.fields.item = content("GitHub home");
        remote.clock.item = hlc(30, 2);
        remote.fields.attachments = vec![attached(1), attached(2), attached(4)];
        let ids = |rebased: &Rebased| {
            merged(rebased)
                .fields
                .attachments
                .iter()
                .map(|attachment| attachment.id().0[0])
                .collect::<Vec<_>>()
        };
        let forward = merge_one(
            Some(&base),
            &Presence::Live(Box::new(local.clone())),
            Some(&Presence::Live(Box::new(remote.clone()))),
            None,
        );
        assert_eq!(ids(&forward), vec![1, 3, 4]);
        assert_eq!(merged(&forward).fields.item, content("GitHub home"));
        let backward = merge_one(
            Some(&base),
            &Presence::Live(Box::new(remote)),
            Some(&Presence::Live(Box::new(local))),
            None,
        );
        assert_eq!(ids(&backward), vec![1, 3, 4]);
    }

    #[test]
    fn an_item_on_both_sides_without_a_base_keeps_the_newer_and_the_other_in_history() {
        let mut local = entry("GitHub work", hlc(30, 1));
        local.fields.tags = vec!["work".to_owned()];
        local.fields.attachments = vec![attached(1), attached(3)];
        let mut remote = entry("GitHub home", hlc(20, 2));
        remote.fields.tags = vec!["home".to_owned()];
        remote.fields.attachments = vec![attached(1), attached(4)];
        let ids = |rebased: &Rebased| {
            merged(rebased)
                .fields
                .attachments
                .iter()
                .map(|attachment| attachment.id().0[0])
                .collect::<Vec<_>>()
        };
        let forward = merge_one(
            None,
            &Presence::Live(Box::new(local.clone())),
            Some(&Presence::Live(Box::new(remote.clone()))),
            None,
        );
        let entry = merged(&forward);
        assert_eq!(entry.fields.item, content("GitHub work"));
        assert_eq!(entry.fields.tags, vec!["work".to_owned()]);
        assert_eq!(entry.fields.history.len(), 1);
        assert_eq!(*entry.fields.history[0].bytes(), content("GitHub home"));
        assert_eq!(ids(&forward), vec![1, 3, 4]);
        assert!(
            forward
                .flags
                .iter()
                .any(|flag| flag.kind == FlagKind::ItemConflict)
        );
        let backward = merge_one(
            None,
            &Presence::Live(Box::new(remote)),
            Some(&Presence::Live(Box::new(local))),
            None,
        );
        assert_eq!(merged(&backward).fields.item, entry.fields.item);
        assert_eq!(merged(&backward).fields.tags, entry.fields.tags);
        assert_eq!(merged(&backward).fields.history, entry.fields.history);
        assert_eq!(ids(&backward), vec![1, 3, 4]);
    }

    #[test]
    fn the_same_item_on_both_sides_without_a_base_is_not_a_conflict() {
        let mut local = entry("GitHub", hlc(20, 1));
        local.fields.attachments = vec![attached(1)];
        let rebased = merge_one(
            None,
            &Presence::Live(Box::new(local.clone())),
            Some(&Presence::Live(Box::new(local.clone()))),
            None,
        );
        assert_eq!(merged(&rebased).fields.item, local.fields.item);
        assert!(merged(&rebased).fields.history.is_empty());
        assert_eq!(merged(&rebased).fields.attachments, vec![attached(1)]);
        assert!(rebased.flags.is_empty());
    }

    #[test]
    fn an_attachment_added_to_a_deleted_item_brings_it_back() {
        let base = entry("GitHub", hlc(10, 1));
        let mut edited = base.clone();
        edited.fields.attachments = vec![attached(7)];
        let revived = merge_one(
            Some(&base),
            &Presence::Deleted,
            Some(&Presence::Live(Box::new(edited))),
            None,
        );
        assert_eq!(merged(&revived).fields.attachments, vec![attached(7)]);
    }

    #[test]
    fn the_outbox_keeps_attachment_manifests() {
        let mut live = entry("GitHub", hlc(10, 1));
        live.fields.attachments = vec![attached(5), attached(6)];
        let outbox = VaultOutbox {
            items: BTreeMap::from([(
                FIRST,
                OutboxItem {
                    base: None,
                    local: Presence::Live(Box::new(live)),
                    sent: Sent::default(),
                },
            )]),
            meta: None,
            delete_vault: false,
            sent_push: None,
            sent_until: None,
        };
        let bytes = vault_outbox_to_cbor(&outbox).unwrap();
        assert_eq!(vault_outbox_from_cbor(&bytes).unwrap(), outbox);
    }

    #[test]
    fn a_metadata_only_change_never_revives_a_deleted_item() {
        let base = entry("GitHub", hlc(10, 1));
        let gone = merge_one(
            Some(&base),
            &Presence::Live(Box::new(base.clone())),
            Some(&Presence::Deleted),
            None,
        );
        assert_eq!(gone.entries[&FIRST], Presence::Deleted);
        assert!(gone.flags.is_empty());
        let mut edited = base.clone();
        edited.fields.item = content("Kept");
        edited.clock.item = hlc(40, 2);
        let revived = merge_one(
            Some(&base),
            &Presence::Deleted,
            Some(&Presence::Live(Box::new(edited))),
            None,
        );
        assert_eq!(merged(&revived).fields.item, content("Kept"));
        assert!(
            revived
                .flags
                .iter()
                .any(|flag| flag.kind == FlagKind::Revived)
        );
    }

    fn dismissal(check: Check, at: u64, password: Option<u8>) -> Dismissal {
        Dismissal {
            check,
            at,
            password: password.map(|byte| [byte; FINGERPRINT_LEN]),
        }
    }

    #[test]
    fn a_dismissal_merges_as_a_register_per_check_without_a_clock_of_its_own() {
        let base = entry("GitHub", hlc(10, 1));
        let mut local = base.clone();
        local.fields.dismissed = vec![
            dismissal(Check::Breached, 5, Some(1)),
            dismissal(Check::Weak, 30, Some(1)),
        ];
        let mut remote = base.clone();
        remote.fields.dismissed = vec![
            dismissal(Check::Reused, 7, Some(1)),
            dismissal(Check::Weak, 40, None),
        ];
        let forward = merge_one(
            Some(&base),
            &Presence::Live(Box::new(local.clone())),
            Some(&Presence::Live(Box::new(remote.clone()))),
            None,
        );
        let expected = vec![
            dismissal(Check::Breached, 5, Some(1)),
            dismissal(Check::Reused, 7, Some(1)),
            dismissal(Check::Weak, 40, None),
        ];
        assert_eq!(merged(&forward).fields.dismissed, expected);
        let backward = merge_one(
            Some(&base),
            &Presence::Live(Box::new(remote)),
            Some(&Presence::Live(Box::new(local))),
            None,
        );
        assert_eq!(merged(&backward).fields.dismissed, expected);
        assert!(forward.flags.is_empty() && backward.flags.is_empty());
    }

    #[test]
    fn a_dismissal_alone_never_revives_an_item_deleted_on_the_other_side() {
        let base = entry("GitHub", hlc(10, 1));
        let mut dismissed = base.clone();
        dismissed.fields.dismissed = vec![dismissal(Check::Weak, 50, Some(1))];
        let gone = merge_one(
            Some(&base),
            &Presence::Deleted,
            Some(&Presence::Live(Box::new(dismissed.clone()))),
            None,
        );
        assert_eq!(gone.entries[&FIRST], Presence::Deleted);
        assert!(gone.flags.is_empty());
        let also_gone = merge_one(
            Some(&base),
            &Presence::Live(Box::new(dismissed)),
            Some(&Presence::Deleted),
            None,
        );
        assert_eq!(also_gone.entries[&FIRST], Presence::Deleted);
    }

    #[test]
    fn a_dismissal_survives_the_outbox_round_trip() {
        let mut local = entry("GitHub", hlc(10, 1));
        local.fields.dismissed = vec![
            dismissal(Check::Breached, 5, None),
            dismissal(Check::Weak, 30, Some(9)),
        ];
        let outbox = VaultOutbox {
            items: BTreeMap::from([(
                FIRST,
                OutboxItem {
                    base: Some(local.clone()),
                    local: Presence::Live(Box::new(local.clone())),
                    sent: Sent::default(),
                },
            )]),
            meta: None,
            delete_vault: false,
            sent_push: None,
            sent_until: None,
        };
        let bytes = vault_outbox_to_cbor(&outbox).unwrap();
        let read = vault_outbox_from_cbor(&bytes).unwrap();
        assert_eq!(read, outbox);
    }

    #[test]
    fn trash_follows_the_hlc_and_a_deleted_folder_clears() {
        let mut base = entry("GitHub", hlc(10, 1));
        base.fields.trashed = Some(3);
        let mut local = base.clone();
        local.fields.trashed = Some(5);
        local.clock.trashed = hlc(20, 1);
        local.fields.tags = vec!["local".to_owned()];
        local.clock.tags = hlc(20, 1);
        let mut remote = base.clone();
        remote.fields.trashed = None;
        remote.clock.trashed = hlc(40, 2);
        remote.fields.folder = Some(MISSING_FOLDER);
        remote.clock.folder = hlc(40, 2);
        let rebased = merge_one(
            Some(&base),
            &Presence::Live(Box::new(local)),
            Some(&Presence::Live(Box::new(remote))),
            None,
        );
        let entry = merged(&rebased);
        assert_eq!(entry.fields.trashed, None);
        assert_eq!(entry.fields.tags, vec!["local".to_owned()]);
        assert_eq!(entry.fields.folder, None);
    }

    #[test]
    fn a_local_move_to_an_existing_folder_survives_a_remote_move_into_a_deleted_folder() {
        let base = entry("GitHub", hlc(10, 1));
        let mut local = base.clone();
        local.fields.folder = Some(FOLDER);
        local.clock.folder = hlc(12, 1);
        let mut remote = base.clone();
        remote.fields.folder = Some(MISSING_FOLDER);
        remote.clock.folder = hlc(40, 2);
        let rebased = merge_one(
            Some(&base),
            &Presence::Live(Box::new(local)),
            Some(&Presence::Live(Box::new(remote))),
            None,
        );
        assert_eq!(merged(&rebased).fields.folder, Some(FOLDER));
    }

    #[test]
    fn vault_delete_against_later_adds_moves_items_to_trash() {
        let mut added = entry("GitHub", hlc(10, 1));
        added.fields.folder = Some(FOLDER);
        let (moved, flagged) = rerun_vault_delete(&[added], 80);
        assert_eq!(flagged, Some(FlagKind::VaultItemsMoved));
        assert_eq!(moved[0].fields.folder, None);
        assert_eq!(moved[0].fields.trashed, Some(80));
        let (none, flagged) = rerun_vault_delete(&[], 80);
        assert_eq!(flagged, None);
        assert!(none.is_empty());
    }

    #[test]
    fn the_outbox_round_trips() {
        let mut edited = entry("GitHub", hlc(20, 1));
        edited.fields.history = vec![Revision::new(content("Old"), 3)];
        edited.fields.folder = Some(FOLDER);
        edited.fields.trashed = Some(9);
        let outbox = VaultOutbox {
            items: BTreeMap::from([
                (
                    FIRST,
                    OutboxItem {
                        base: Some(entry("GitHub", hlc(10, 1))),
                        local: Presence::Live(Box::new(edited)),
                        sent: Sent::default(),
                    },
                ),
                (
                    SECOND,
                    OutboxItem {
                        base: None,
                        local: Presence::Deleted,
                        sent: Sent::default(),
                    },
                ),
            ]),
            meta: Some(MetaDelta {
                base: meta("Personal", 0, hlc(1, 1)),
                local: meta("Renamed", 1, hlc(2, 1)),
            }),
            delete_vault: false,
            sent_push: None,
            sent_until: None,
        };
        let bytes = vault_outbox_to_cbor(&outbox).unwrap();
        assert_eq!(vault_outbox_from_cbor(&bytes).unwrap(), outbox);
    }

    #[test]
    fn the_outbox_gives_up_what_was_sent_before_it_refuses_an_edit() {
        let mut sent = entry("Sent", hlc(20, 1));
        sent.version = 2;
        let mut later = entry("Later", hlc(30, 1));
        later.version = 3;
        let mut outbox = VaultOutbox {
            items: BTreeMap::from([(
                FIRST,
                OutboxItem {
                    base: Some(entry("Base", hlc(10, 1))),
                    local: Presence::Live(Box::new(later)),
                    sent: Sent {
                        version: Some(2),
                        copy: Some(sent),
                        earlier: vec![entry("Earlier", hlc(15, 1))],
                    },
                },
            )]),
            meta: None,
            delete_vault: false,
            sent_push: Some(SentPush {
                hash: [7; 32],
                records: vec![
                    SyncRecord {
                        item: FIRST,
                        version: 2,
                        state: SyncRecordState::Live {
                            envelope: vec![1; 40],
                            wrapped_key: vec![2; 40],
                        },
                    },
                    SyncRecord {
                        item: SECOND,
                        version: 3,
                        state: SyncRecordState::Deleted,
                    },
                ],
                since: 8,
                until: 9,
                refused: true,
            }),
            sent_until: Some(11),
        };
        let full = vault_outbox_to_cbor(&outbox).unwrap();
        assert_eq!(vault_outbox_from_cbor(&full).unwrap(), outbox);
        assert_eq!(outbox_within(&outbox, full.len()).unwrap(), full);
        let reduced = outbox_within(&outbox, full.len() - 1).unwrap();
        outbox.items.get_mut(&FIRST).unwrap().sent = Sent::default();
        assert_eq!(vault_outbox_from_cbor(&reduced).unwrap(), outbox);
        assert_eq!(vault_outbox_to_cbor(&outbox).unwrap(), reduced);
        assert!(full.len() < 2 * reduced.len());
        assert_eq!(outbox_within(&outbox, reduced.len()).unwrap(), reduced);
        let reduced = outbox_within(&outbox, reduced.len() - 1).unwrap();
        outbox.sent_push = None;
        assert_eq!(vault_outbox_from_cbor(&reduced).unwrap(), outbox);
        assert_eq!(outbox_within(&outbox, reduced.len()).unwrap(), reduced);
        assert_eq!(
            outbox_within(&outbox, reduced.len() - 1),
            Err(VaultError::TooLarge)
        );
    }

    #[test]
    fn copies_are_held_back_by_number_and_size() {
        let held = |copies: usize, len: usize, sent: u64| {
            let mut copy = entry("Sent", hlc(10, 1));
            copy.fields.item = Zeroizing::new(vec![7; len]);
            let local = Presence::Live(Box::new(entry("Local", hlc(20, 1))));
            let earlier = vec![copy; copies];
            let sent = Sent {
                version: Some(sent),
                copy: None,
                earlier,
            };
            let item = OutboxItem {
                base: None,
                local,
                sent,
            };
            let items = BTreeMap::from([(FIRST, item)]);
            let outbox = VaultOutbox {
                items,
                ..VaultOutbox::default()
            };
            outbox.holds_too_many_copies()
        };
        let current = entry("Local", hlc(20, 1)).version;
        let changed = current + 1;
        assert!(!held(MAX_SENT_COPIES - 1, 9, changed));
        assert!(held(MAX_SENT_COPIES, 9, changed));
        assert!(!held(MAX_SENT_COPIES, 9, current));
        assert!(!held(1, MAX_SENT_COPIES_LEN - 1024, changed));
        assert!(held(1, MAX_SENT_COPIES_LEN, changed));
        assert!(!held(1, MAX_SENT_COPIES_LEN, current));
    }

    #[derive(Clone, Copy, Debug)]
    enum Op {
        Edit,
        Tags,
        Trash,
        Untrash,
        Favourite,
        Order,
        Delete,
        Create,
        Folder,
        MetaName,
    }

    const OPS: [Op; 10] = [
        Op::Edit,
        Op::Tags,
        Op::Trash,
        Op::Untrash,
        Op::Favourite,
        Op::Order,
        Op::Delete,
        Op::Create,
        Op::Folder,
        Op::MetaName,
    ];

    #[derive(Clone, Debug)]
    struct Sim {
        entries: BTreeMap<ItemId, Presence>,
        meta: VaultMeta,
    }

    fn ancestor() -> Sim {
        let stamp = hlc(1_000, 9);
        Sim {
            entries: BTreeMap::from([
                (FIRST, live("First", stamp)),
                (SECOND, live("Second", stamp)),
            ]),
            meta: meta("Personal", 0, stamp),
        }
    }

    fn fork(ancestor: &Sim, replica: u8, ops: &[u8]) -> Sim {
        let mut sim = ancestor.clone();
        for (step, op) in ops.iter().enumerate() {
            apply(
                &mut sim,
                replica,
                u32::try_from(step).unwrap(),
                OPS[usize::from(*op)],
            );
        }
        sim
    }

    fn apply(sim: &mut Sim, replica: u8, step: u32, op: Op) {
        let stamp = hlc(10_000 + u64::from(replica) * 100 + u64::from(step), replica);
        let item = if step.is_multiple_of(2) {
            FIRST
        } else {
            SECOND
        };
        match op {
            Op::MetaName => {
                sim.meta.name = format!("Vault{replica}");
                sim.meta.hlc = stamp;
            }
            Op::Create => {
                let mut id = [0x50; ID_LEN];
                id[0] = replica;
                id[1] = u8::try_from(step).unwrap_or(0);
                sim.entries
                    .insert(ItemId(id), live(&format!("new {replica}"), stamp));
            }
            Op::Delete => {
                if let Some(Presence::Live(_)) = sim.entries.get(&item) {
                    sim.entries.insert(item, Presence::Deleted);
                }
            }
            other => {
                let Some(Presence::Live(entry)) = sim.entries.get_mut(&item) else {
                    return;
                };
                match other {
                    Op::Edit => {
                        entry.fields.item = content(&format!("edit {replica} {step}"));
                        entry.clock.item = stamp;
                    }
                    Op::Tags => {
                        entry.fields.tags = vec![format!("t{replica}")];
                        entry.clock.tags = stamp;
                    }
                    Op::Trash => {
                        entry.fields.trashed = Some(u64::from(replica) + 1);
                        entry.clock.trashed = stamp;
                    }
                    Op::Untrash => {
                        entry.fields.trashed = None;
                        entry.clock.trashed = stamp;
                    }
                    Op::Favourite => {
                        entry.fields.favourite = Some(u64::from(step));
                        entry.clock.favourite = stamp;
                    }
                    Op::Order => {
                        entry.fields.order = u64::from(step) + u64::from(replica);
                        entry.clock.order = stamp;
                    }
                    Op::Folder => {
                        entry.fields.folder = Some(if step.is_multiple_of(4) {
                            MISSING_FOLDER
                        } else {
                            FOLDER
                        });
                        entry.clock.folder = stamp;
                    }
                    Op::Create | Op::Delete | Op::MetaName => {}
                }
                entry.fields.updated = entry.fields.updated.max(u64::from(step));
                entry.version = entry.version.saturating_add(1);
            }
        }
    }

    fn diff(base: &Sim, local: &Sim) -> BTreeMap<ItemId, OutboxItem> {
        let mut ids = BTreeSet::new();
        ids.extend(base.entries.keys().copied());
        ids.extend(local.entries.keys().copied());
        ids.into_iter()
            .filter(|id| base.entries.get(id) != local.entries.get(id))
            .map(|id| {
                let base_entry = match base.entries.get(&id) {
                    Some(Presence::Live(entry)) => Some((**entry).clone()),
                    _ => None,
                };
                let local = local.entries.get(&id).cloned().unwrap_or(Presence::Deleted);
                (
                    id,
                    OutboxItem {
                        base: base_entry,
                        local,
                        sent: Sent::default(),
                    },
                )
            })
            .collect()
    }

    fn sync_sequence(order: &[&Sim], ancestor: &Sim, folders: &BTreeSet<ItemId>) -> Rebased {
        let mut entries = order[0].entries.clone();
        let mut meta = order[0].meta.clone();
        for replica in &order[1..] {
            let rebased = rebase(
                &diff(ancestor, replica),
                &entries,
                folders,
                MetaSides {
                    base: &ancestor.meta,
                    local: &replica.meta,
                    remote: &meta,
                    labels: &[],
                },
                None,
            );
            entries = rebased.entries;
            meta = rebased.meta;
        }
        Rebased {
            entries,
            meta,
            flags: Vec::new(),
        }
    }

    type Canon = Option<(
        Zeroizing<Vec<u8>>,
        Vec<String>,
        Option<ItemId>,
        Option<u64>,
        u64,
        Option<u64>,
    )>;

    fn canon(presence: &Presence) -> Canon {
        match presence {
            Presence::Deleted => None,
            Presence::Live(entry) => Some((
                entry.fields.item.clone(),
                entry.fields.tags.clone(),
                entry.fields.folder,
                entry.fields.favourite,
                entry.fields.order,
                entry.fields.trashed,
            )),
        }
    }

    fn project(rebased: &Rebased) -> (BTreeMap<ItemId, Canon>, VaultMeta) {
        (
            rebased
                .entries
                .iter()
                .map(|(id, presence)| (*id, canon(presence)))
                .collect(),
            rebased.meta.clone(),
        )
    }

    fn kept(rebased: &Rebased, id: ItemId, bytes: &Zeroizing<Vec<u8>>) -> bool {
        match rebased.entries.get(&id) {
            Some(Presence::Live(entry)) => {
                entry.fields.item == *bytes
                    || entry
                        .fields
                        .history
                        .iter()
                        .any(|revision| revision.bytes() == bytes)
            }
            _ => true,
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn replicas_converge_and_no_edit_of_a_live_item_is_lost(
            left in prop::collection::vec(0u8..10, 0..8),
            middle in prop::collection::vec(0u8..10, 0..8),
            right in prop::collection::vec(0u8..10, 0..8),
        ) {
            let ancestor = ancestor();
            let folders = BTreeSet::from([FOLDER]);
            let replicas = [fork(&ancestor, 1, &left), fork(&ancestor, 2, &middle), fork(&ancestor, 3, &right)];
            for (a, b) in [(0, 1), (0, 2), (1, 2)] {
                let ab = sync_sequence(&[&replicas[a], &replicas[b]], &ancestor, &folders);
                let ba = sync_sequence(&[&replicas[b], &replicas[a]], &ancestor, &folders);
                prop_assert_eq!(project(&ab), project(&ba));
            }
            let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
            let merged: Vec<Rebased> = orders
                .into_iter()
                .map(|order| sync_sequence(
                    &[&replicas[order[0]], &replicas[order[1]], &replicas[order[2]]],
                    &ancestor,
                    &folders,
                ))
                .collect();
            for rebased in &merged {
                prop_assert_eq!(project(rebased), project(&merged[0]));
                for replica in &replicas {
                    for (id, presence) in &replica.entries {
                        let unchanged = matches!(
                            (ancestor.entries.get(id), presence),
                            (Some(Presence::Live(base)), Presence::Live(entry))
                                if base.fields.item == entry.fields.item
                        );
                        if let Presence::Live(entry) = presence && !unchanged {
                            prop_assert!(kept(rebased, *id, &entry.fields.item));
                        }
                    }
                }
            }
        }
    }

    fn merged_meta(local: VaultMeta, remote: VaultMeta, auth: Option<u64>) -> VaultMeta {
        let base = meta("X", 0, hlc(200_000_000, 2));
        merge_meta(
            MetaSides {
                base: &base,
                local: &local,
                remote: &remote,
                labels: &[],
            },
            auth,
        )
    }

    #[test]
    fn an_unchanged_remote_vault_name_never_overrides_a_later_local_rename() {
        let remote = meta("X", 0, hlc(200_000_000, 2));
        for auth in [None, Some(1_000)] {
            let local = meta("Y", 0, hlc(50_000_000, 1));
            assert_eq!(merged_meta(local.clone(), remote.clone(), auth), local);
        }
    }

    #[test]
    fn a_remote_vault_rename_still_wins_over_an_older_unchanged_local_name() {
        let local = meta("X", 0, hlc(100_000_000, 1));
        let remote = meta("Z", 0, hlc(300_000_000, 2));
        assert_eq!(merged_meta(local, remote.clone(), None), remote);
    }

    #[test]
    fn a_remote_vault_rename_wins_over_a_newer_local_head_that_kept_the_name() {
        let local = meta("X", 0, hlc(400_000_000, 1));
        let remote = meta("Z", 0, hlc(300_000_000, 2));
        assert_eq!(merged_meta(local.clone(), remote.clone(), None), remote);
        assert_eq!(merged_meta(local.clone(), remote, Some(1_000)), local);
    }

    #[test]
    fn an_unchanged_remote_flag_never_overrides_a_local_change() {
        let mut base = entry("GitHub", hlc(100, 2));
        base.fields.favourite = Some(1);
        base.fields.trashed = None;
        let mut local = base.clone();
        local.fields.favourite = None;
        local.fields.trashed = Some(5);
        local.clock.favourite = hlc(50, 1);
        local.clock.trashed = hlc(50, 1);
        let remote = base.clone();
        for auth in [None, Some(1)] {
            let rebased = merge_one(
                Some(&base),
                &Presence::Live(Box::new(local.clone())),
                Some(&Presence::Live(Box::new(remote.clone()))),
                auth,
            );
            let entry = merged(&rebased);
            assert_eq!(entry.fields.favourite, None);
            assert_eq!(entry.fields.trashed, Some(5));
        }
    }
}
