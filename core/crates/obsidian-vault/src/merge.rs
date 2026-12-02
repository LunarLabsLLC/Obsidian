use std::collections::{BTreeMap, BTreeSet};

use obsidian_otp::{Algorithm, Digits, OtpKind};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use zeroize::Zeroizing;

use crate::cbor::{decode_prefix, encode_secret};
use crate::hlc::Hlc;
use crate::model::entry::{ConflictField, Entry, MAX_CONFLICTS};
use crate::{ID_LEN, ItemId, VaultError};

pub(crate) const REMOTE_HLC_LIMIT_MS: u64 = 24 * 60 * 60 * 1000;

pub(crate) fn remote_hlc_accepted(hlc: Hlc, authenticated_ms: Option<u64>) -> bool {
    match authenticated_ms {
        Some(authenticated) => hlc.ms().saturating_sub(authenticated) <= REMOTE_HLC_LIMIT_MS,
        None => true,
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct SecretMaterial {
    pub(crate) hotp: bool,
    pub(crate) period: u32,
    pub(crate) secret: Vec<u8>,
    pub(crate) algorithm: Algorithm,
    pub(crate) digits: Digits,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub(crate) enum TextField {
    Issuer,
    Account,
    Name,
    Icon,
    Tags,
    Domains,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct FieldConflict {
    pub(crate) field: TextField,
    pub(crate) text: Option<String>,
    pub(crate) texts: Option<Vec<String>>,
    pub(crate) hlc: Hlc,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Fields {
    pub(crate) secret: SecretMaterial,
    pub(crate) counter: u64,
    pub(crate) issuer: Option<String>,
    pub(crate) account: String,
    pub(crate) name: Option<String>,
    pub(crate) icon: Option<String>,
    pub(crate) tags: Vec<String>,
    pub(crate) domains: Vec<String>,
    pub(crate) folder: Option<ItemId>,
    pub(crate) favourite: Option<u64>,
    pub(crate) order: u64,
    pub(crate) trashed: Option<u64>,
    pub(crate) conflicts: Vec<FieldConflict>,
    pub(crate) created: u64,
    pub(crate) updated: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct FieldClock {
    pub(crate) secret: Hlc,
    pub(crate) counter: Hlc,
    pub(crate) issuer: Hlc,
    pub(crate) account: Hlc,
    pub(crate) name: Hlc,
    pub(crate) icon: Hlc,
    pub(crate) tags: Hlc,
    pub(crate) domains: Hlc,
    pub(crate) folder: Hlc,
    pub(crate) favourite: Hlc,
    pub(crate) order: Hlc,
    pub(crate) trashed: Hlc,
}

impl FieldClock {
    pub(crate) fn at(hlc: Hlc) -> Self {
        Self {
            secret: hlc,
            counter: hlc,
            issuer: hlc,
            account: hlc,
            name: hlc,
            icon: hlc,
            tags: hlc,
            domains: hlc,
            folder: hlc,
            favourite: hlc,
            order: hlc,
            trashed: hlc,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct LiveEntry {
    pub(crate) fields: Fields,
    pub(crate) clock: FieldClock,
    pub(crate) version: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Presence {
    Live(Box<LiveEntry>),
    Deleted { counter: u64 },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VaultMeta {
    pub(crate) name: String,
    pub(crate) order: u64,
    pub(crate) hlc: Hlc,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct OutboxItem {
    pub(crate) base: Option<LiveEntry>,
    pub(crate) local: Presence,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FlagKind {
    SecretSplit,
    FieldConflict,
    Revived,
    VaultEntriesMoved,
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
}

struct MergeCtx<'a> {
    folders: &'a BTreeSet<ItemId>,
    authenticated_ms: Option<u64>,
    new_id: &'a mut dyn FnMut() -> ItemId,
    flags: &'a mut Vec<MergeFlag>,
    spawned: &'a mut Vec<(ItemId, LiveEntry)>,
}

pub(crate) fn rebase(
    outbox: &BTreeMap<ItemId, OutboxItem>,
    snapshot: &BTreeMap<ItemId, Presence>,
    folders: &BTreeSet<ItemId>,
    metas: MetaSides<'_>,
    authenticated_ms: Option<u64>,
    new_id: &mut dyn FnMut() -> ItemId,
) -> Rebased {
    let mut flags = Vec::new();
    let mut spawned = Vec::new();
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
                        new_id,
                        flags: &mut flags,
                        spawned: &mut spawned,
                    },
                ),
            );
        } else if let Some(remote) = snapshot.get(&id) {
            entries.insert(id, remote.clone());
        }
    }
    for (id, entry) in spawned {
        entries.insert(id, Presence::Live(Box::new(entry)));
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
    entries: &[LiveEntry],
    now: u64,
) -> (Vec<LiveEntry>, Option<FlagKind>) {
    let flagged = (!entries.is_empty()).then_some(FlagKind::VaultEntriesMoved);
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
    } = metas;
    if remote_hlc_accepted(remote.hlc, authenticated_ms) && remote.hlc > local.hlc {
        remote.clone()
    } else if local.hlc >= base.hlc {
        local.clone()
    } else {
        base.clone()
    }
}

fn merge_presence(
    item: ItemId,
    base: Option<&LiveEntry>,
    local: &Presence,
    remote: Option<&Presence>,
    ctx: &mut MergeCtx<'_>,
) -> Presence {
    match (local, remote) {
        (Presence::Live(local_entry), None) => {
            if base.is_none() {
                return Presence::Live(local_entry.clone());
            }
            if user_edit(base, local_entry) {
                ctx.flags.push(MergeFlag {
                    item,
                    kind: FlagKind::Revived,
                });
                let mut revived = local_entry.clone();
                revived.fields.counter = revived.fields.counter.max(base_counter(base));
                Presence::Live(revived)
            } else {
                Presence::Deleted {
                    counter: local_entry.fields.counter.max(base_counter(base)),
                }
            }
        }
        (Presence::Deleted { counter }, None) => Presence::Deleted { counter: *counter },
        (Presence::Deleted { counter }, Some(Presence::Deleted { counter: remote })) => {
            Presence::Deleted {
                counter: (*counter).max(*remote),
            }
        }
        (Presence::Deleted { counter }, Some(Presence::Live(remote_entry))) => {
            if user_edit(base, remote_entry) {
                ctx.flags.push(MergeFlag {
                    item,
                    kind: FlagKind::Revived,
                });
                let mut revived = remote_entry.clone();
                revived.fields.counter = revived.fields.counter.max(*counter);
                Presence::Live(revived)
            } else {
                Presence::Deleted {
                    counter: (*counter).max(remote_entry.fields.counter),
                }
            }
        }
        (Presence::Live(local_entry), Some(Presence::Deleted { counter })) => {
            if user_edit(base, local_entry) {
                ctx.flags.push(MergeFlag {
                    item,
                    kind: FlagKind::Revived,
                });
                let mut revived = local_entry.clone();
                revived.fields.counter = revived.fields.counter.max(*counter);
                Presence::Live(revived)
            } else {
                Presence::Deleted {
                    counter: local_entry.fields.counter.max(*counter),
                }
            }
        }
        (Presence::Live(local_entry), Some(Presence::Live(remote_entry))) => {
            merge_live(item, base, local_entry, remote_entry, ctx)
        }
    }
}

fn merge_live(
    item: ItemId,
    base: Option<&LiveEntry>,
    local: &LiveEntry,
    remote: &LiveEntry,
    ctx: &mut MergeCtx<'_>,
) -> Presence {
    let remote_secret_ok = remote_hlc_accepted(remote.clock.secret, ctx.authenticated_ms);
    let base_secret = base.map(|entry| &entry.fields.secret);
    let local_secret_changed = base_secret.is_none_or(|secret| secret != &local.fields.secret);
    let remote_secret_changed =
        remote_secret_ok && base_secret.is_none_or(|secret| secret != &remote.fields.secret);
    if local_secret_changed && remote_secret_changed && local.fields.secret != remote.fields.secret
    {
        ctx.flags.push(MergeFlag {
            item,
            kind: FlagKind::SecretSplit,
        });
        let remote_wins = remote_secret_ok && remote.clock.secret > local.clock.secret;
        let (kept, other) = if remote_wins {
            (remote, local)
        } else {
            (local, remote)
        };
        let mut copy = other.clone();
        copy.version = 1;
        let spawned_id = (ctx.new_id)();
        ctx.flags.push(MergeFlag {
            item: spawned_id,
            kind: FlagKind::SecretSplit,
        });
        ctx.spawned.push((spawned_id, copy));
        let mut kept = kept.clone();
        kept.version = local.version.max(remote.version);
        return Presence::Live(Box::new(kept));
    }

    let mut fields = local.fields.clone();
    let mut clock = local.clock;
    let secret = three_way(
        base_secret.unwrap_or(&local.fields.secret),
        &local.fields.secret,
        local.clock.secret,
        &remote.fields.secret,
        remote.clock.secret,
        ctx.authenticated_ms,
    );
    fields.secret = secret.value;
    clock.secret = secret.hlc;

    let counter = merge_counter(
        local.fields.counter,
        local.clock.counter,
        remote.fields.counter,
        remote.clock.counter,
        ctx.authenticated_ms,
    );
    fields.counter = counter.0;
    clock.counter = counter.1;

    let authenticated_ms = ctx.authenticated_ms;
    let folders = ctx.folders;
    let mut losers = Vec::new();
    assign_text(
        TextMerge {
            slot: &mut fields.issuer,
            clock: &mut clock.issuer,
            base: base.map(|entry| &entry.fields.issuer),
            local: &local.fields.issuer,
            local_hlc: local.clock.issuer,
            remote: &remote.fields.issuer,
            remote_hlc: remote.clock.issuer,
            authenticated_ms,
            field: TextField::Issuer,
        },
        &mut losers,
    );
    assign_text(
        TextMerge {
            slot: &mut fields.account,
            clock: &mut clock.account,
            base: base.map(|entry| &entry.fields.account),
            local: &local.fields.account,
            local_hlc: local.clock.account,
            remote: &remote.fields.account,
            remote_hlc: remote.clock.account,
            authenticated_ms,
            field: TextField::Account,
        },
        &mut losers,
    );
    assign_text(
        TextMerge {
            slot: &mut fields.name,
            clock: &mut clock.name,
            base: base.map(|entry| &entry.fields.name),
            local: &local.fields.name,
            local_hlc: local.clock.name,
            remote: &remote.fields.name,
            remote_hlc: remote.clock.name,
            authenticated_ms,
            field: TextField::Name,
        },
        &mut losers,
    );
    assign_text(
        TextMerge {
            slot: &mut fields.icon,
            clock: &mut clock.icon,
            base: base.map(|entry| &entry.fields.icon),
            local: &local.fields.icon,
            local_hlc: local.clock.icon,
            remote: &remote.fields.icon,
            remote_hlc: remote.clock.icon,
            authenticated_ms,
            field: TextField::Icon,
        },
        &mut losers,
    );
    assign_text(
        TextMerge {
            slot: &mut fields.tags,
            clock: &mut clock.tags,
            base: base.map(|entry| &entry.fields.tags),
            local: &local.fields.tags,
            local_hlc: local.clock.tags,
            remote: &remote.fields.tags,
            remote_hlc: remote.clock.tags,
            authenticated_ms,
            field: TextField::Tags,
        },
        &mut losers,
    );
    assign_text(
        TextMerge {
            slot: &mut fields.domains,
            clock: &mut clock.domains,
            base: base.map(|entry| &entry.fields.domains),
            local: &local.fields.domains,
            local_hlc: local.clock.domains,
            remote: &remote.fields.domains,
            remote_hlc: remote.clock.domains,
            authenticated_ms,
            field: TextField::Domains,
        },
        &mut losers,
    );

    let folder = higher(
        &local.fields.folder,
        local.clock.folder,
        &remote.fields.folder,
        remote.clock.folder,
        authenticated_ms,
    );
    fields.folder = (*folder.0).filter(|folder| folders.contains(folder));
    clock.folder = folder.1;

    let favourite = higher(
        &local.fields.favourite,
        local.clock.favourite,
        &remote.fields.favourite,
        remote.clock.favourite,
        authenticated_ms,
    );
    fields.favourite = *favourite.0;
    clock.favourite = favourite.1;

    let order = higher(
        &local.fields.order,
        local.clock.order,
        &remote.fields.order,
        remote.clock.order,
        authenticated_ms,
    );
    fields.order = *order.0;
    clock.order = order.1;

    let trashed = higher(
        &local.fields.trashed,
        local.clock.trashed,
        &remote.fields.trashed,
        remote.clock.trashed,
        authenticated_ms,
    );
    fields.trashed = *trashed.0;
    clock.trashed = trashed.1;

    if !losers.is_empty() {
        ctx.flags.push(MergeFlag {
            item,
            kind: FlagKind::FieldConflict,
        });
    }
    let mut conflicts = local.fields.conflicts.clone();
    conflicts.extend(remote.fields.conflicts.clone());
    conflicts.extend(losers);
    fields.conflicts = cap_conflicts(conflicts);
    fields.created = base.map_or(local.fields.created, |entry| entry.fields.created);
    fields.updated = local.fields.updated.max(remote.fields.updated);

    Presence::Live(Box::new(LiveEntry {
        fields,
        clock,
        version: local.version.max(remote.version),
    }))
}

struct TextMerge<'a, T> {
    slot: &'a mut T,
    clock: &'a mut Hlc,
    base: Option<&'a T>,
    local: &'a T,
    local_hlc: Hlc,
    remote: &'a T,
    remote_hlc: Hlc,
    authenticated_ms: Option<u64>,
    field: TextField,
}

fn assign_text<T: Clone + PartialEq + ConflictValue>(
    merge: TextMerge<'_, T>,
    losers: &mut Vec<FieldConflict>,
) {
    let TextMerge {
        slot,
        clock,
        base,
        local,
        local_hlc,
        remote,
        remote_hlc,
        authenticated_ms,
        field,
    } = merge;
    let merged = three_way(
        base.unwrap_or(local),
        local,
        local_hlc,
        remote,
        remote_hlc,
        authenticated_ms,
    );
    *slot = merged.value;
    *clock = merged.hlc;
    if let Some((value, hlc)) = merged.loser {
        losers.push(conflict_from(field, &value, hlc));
    }
}

fn conflict_from<T: ConflictValue>(field: TextField, value: &T, hlc: Hlc) -> FieldConflict {
    let (text, texts) = value.conflict_parts();
    FieldConflict {
        field,
        text,
        texts,
        hlc,
    }
}

trait ConflictValue {
    fn conflict_parts(&self) -> (Option<String>, Option<Vec<String>>);
}

impl ConflictValue for Option<String> {
    fn conflict_parts(&self) -> (Option<String>, Option<Vec<String>>) {
        (self.clone(), None)
    }
}

impl ConflictValue for String {
    fn conflict_parts(&self) -> (Option<String>, Option<Vec<String>>) {
        (Some(self.clone()), None)
    }
}

impl ConflictValue for Vec<String> {
    fn conflict_parts(&self) -> (Option<String>, Option<Vec<String>>) {
        (None, Some(self.clone()))
    }
}

struct Picked<T> {
    value: T,
    hlc: Hlc,
    loser: Option<(T, Hlc)>,
}

fn three_way<T: Clone + PartialEq>(
    base: &T,
    local: &T,
    local_hlc: Hlc,
    remote: &T,
    remote_hlc: Hlc,
    authenticated_ms: Option<u64>,
) -> Picked<T> {
    let remote_ok = remote_hlc_accepted(remote_hlc, authenticated_ms);
    let local_changed = local != base;
    let remote_changed = remote_ok && remote != base;
    match (local_changed, remote_changed) {
        (false, false) => {
            let (_, hlc) = higher(base, local_hlc, base, remote_hlc, authenticated_ms);
            Picked {
                value: base.clone(),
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
            if remote_ok && remote_hlc > local_hlc {
                Picked {
                    value: remote.clone(),
                    hlc: remote_hlc,
                    loser: Some((local.clone(), local_hlc)),
                }
            } else {
                Picked {
                    value: local.clone(),
                    hlc: local_hlc,
                    loser: remote_ok.then(|| (remote.clone(), remote_hlc)),
                }
            }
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

fn merge_counter(
    local: u64,
    local_hlc: Hlc,
    remote: u64,
    remote_hlc: Hlc,
    authenticated_ms: Option<u64>,
) -> (u64, Hlc) {
    let remote_ok = remote_hlc_accepted(remote_hlc, authenticated_ms);
    let remote_counter = if remote_ok { remote } else { local };
    let counter = local.max(remote_counter);
    let hlc =
        if counter == remote_counter && remote_ok && (counter > local || remote_hlc > local_hlc) {
            remote_hlc
        } else {
            local_hlc
        };
    (counter, hlc)
}

fn cap_conflicts(mut conflicts: Vec<FieldConflict>) -> Vec<FieldConflict> {
    conflicts.sort_by(|left, right| right.hlc.cmp(&left.hlc).then(left.field.cmp(&right.field)));
    conflicts.dedup_by(|left, right| {
        left.field == right.field
            && left.text == right.text
            && left.texts == right.texts
            && left.hlc == right.hlc
    });
    conflicts.truncate(MAX_CONFLICTS);
    conflicts.sort_by(|left, right| left.field.cmp(&right.field).then(left.hlc.cmp(&right.hlc)));
    conflicts
}

fn user_edit(base: Option<&LiveEntry>, side: &LiveEntry) -> bool {
    let Some(base) = base else {
        return true;
    };
    !same_user_fields(&base.fields, &side.fields) || newer_user_clock(&base.clock, &side.clock)
}

fn newer_user_clock(base: &FieldClock, side: &FieldClock) -> bool {
    side.secret > base.secret
        || side.issuer > base.issuer
        || side.account > base.account
        || side.name > base.name
        || side.icon > base.icon
        || side.tags > base.tags
        || side.domains > base.domains
        || side.folder > base.folder
        || side.favourite > base.favourite
        || side.order > base.order
        || side.trashed > base.trashed
}

fn same_user_fields(left: &Fields, right: &Fields) -> bool {
    left.secret == right.secret
        && left.issuer == right.issuer
        && left.account == right.account
        && left.name == right.name
        && left.icon == right.icon
        && left.tags == right.tags
        && left.domains == right.domains
        && left.folder == right.folder
        && left.favourite == right.favourite
        && left.order == right.order
        && left.trashed == right.trashed
}

fn base_counter(base: Option<&LiveEntry>) -> u64 {
    base.map_or(0, |entry| entry.fields.counter)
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
}

pub(crate) const OUTBOX_LIMIT: usize = 8 * 1024 * 1024;

pub(crate) fn live_from_entry(
    entry: &Entry,
    version: u64,
    clock: FieldClock,
) -> Result<LiveEntry, VaultError> {
    let (hotp, period, counter) = match entry.kind() {
        OtpKind::Totp { period } => (false, period.seconds(), 0),
        OtpKind::Hotp { counter } => (true, PeriodOrHotp::HOTP_PERIOD, counter),
    };
    let conflicts = entry
        .conflicts()
        .iter()
        .map(|conflict| FieldConflict {
            field: TextField::from_conflict(conflict.field()),
            text: conflict.text().map(str::to_owned),
            texts: conflict.texts().map(|texts| texts.to_vec()),
            hlc: conflict.hlc(),
        })
        .collect();
    Ok(LiveEntry {
        fields: Fields {
            secret: SecretMaterial {
                hotp,
                period,
                secret: entry.otp().secret().expose().to_vec(),
                algorithm: entry.algorithm(),
                digits: entry.digits(),
            },
            counter,
            issuer: entry.issuer().map(str::to_owned),
            account: entry.account().to_owned(),
            name: entry.name().map(str::to_owned),
            icon: entry.icon().map(str::to_owned),
            tags: entry.tags().to_vec(),
            domains: entry.domains().to_vec(),
            folder: entry.folder(),
            favourite: entry.favourite(),
            order: entry.order(),
            trashed: entry.trashed(),
            conflicts,
            created: entry.created(),
            updated: entry.updated(),
        },
        clock,
        version,
    })
}

struct PeriodOrHotp;

impl PeriodOrHotp {
    const HOTP_PERIOD: u32 = 30;
}

pub(crate) fn stamp_edit(
    before: &LiveEntry,
    after: &Entry,
    version: u64,
    hlc: Hlc,
) -> Result<LiveEntry, VaultError> {
    let mut live = live_from_entry(after, version, before.clock)?;
    let previous = &before.fields;
    let next = &live.fields;
    if previous.secret != next.secret {
        live.clock.secret = hlc;
    }
    if previous.counter != next.counter {
        live.clock.counter = hlc;
    }
    if previous.issuer != next.issuer {
        live.clock.issuer = hlc;
    }
    if previous.account != next.account {
        live.clock.account = hlc;
    }
    if previous.name != next.name {
        live.clock.name = hlc;
    }
    if previous.icon != next.icon {
        live.clock.icon = hlc;
    }
    if previous.tags != next.tags {
        live.clock.tags = hlc;
    }
    if previous.domains != next.domains {
        live.clock.domains = hlc;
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

impl From<TextField> for ConflictField {
    fn from(field: TextField) -> Self {
        match field {
            TextField::Issuer => Self::Issuer,
            TextField::Account => Self::Account,
            TextField::Name => Self::Name,
            TextField::Icon => Self::Icon,
            TextField::Tags => Self::Tags,
            TextField::Domains => Self::Domains,
        }
    }
}

impl TextField {
    fn from_conflict(field: ConflictField) -> Self {
        match field {
            ConflictField::Issuer => Self::Issuer,
            ConflictField::Account => Self::Account,
            ConflictField::Name => Self::Name,
            ConflictField::Icon => Self::Icon,
            ConflictField::Tags => Self::Tags,
            ConflictField::Domains => Self::Domains,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Issuer => "issuer",
            Self::Account => "account",
            Self::Name => "name",
            Self::Icon => "icon",
            Self::Tags => "tags",
            Self::Domains => "domains",
        }
    }

    fn parse(name: &str) -> Result<Self, VaultError> {
        Ok(match name {
            "issuer" => Self::Issuer,
            "account" => Self::Account,
            "name" => Self::Name,
            "icon" => Self::Icon,
            "tags" => Self::Tags,
            "domains" => Self::Domains,
            _ => return Err(VaultError::InvalidField),
        })
    }
}

pub(crate) fn vault_outbox_to_cbor(outbox: &VaultOutbox) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let bytes = encode_secret(&WireVaultOutbox::from_outbox(outbox), 0);
    if bytes.len() > OUTBOX_LIMIT {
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
}

#[derive(Serialize, Deserialize)]
struct WireItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    base: Option<WireLive>,
    counter: u64,
    deleted: bool,
    item: ByteArray<ID_LEN>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local: Option<WireLive>,
}

#[derive(Serialize, Deserialize)]
struct WireLive {
    account: String,
    algorithm: String,
    clocks: Vec<WireStamp>,
    conflicts: Vec<WireFieldConflict>,
    counter: u64,
    created: u64,
    digits: u8,
    domains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    favourite: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<ByteArray<ID_LEN>>,
    hotp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    order: u64,
    period: u32,
    secret: ByteBuf,
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trashed: Option<u64>,
    updated: u64,
    version: u64,
}

#[derive(Serialize, Deserialize)]
struct WireStamp {
    device: ByteArray<ID_LEN>,
    logical: u32,
    ms: u64,
}

#[derive(Serialize, Deserialize)]
struct WireFieldConflict {
    device: ByteArray<ID_LEN>,
    field: String,
    logical: u32,
    ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    texts: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize)]
struct WireMetaDelta {
    base_device: ByteArray<ID_LEN>,
    base_logical: u32,
    base_ms: u64,
    base_name: String,
    base_order: u64,
    local_device: ByteArray<ID_LEN>,
    local_logical: u32,
    local_ms: u64,
    local_name: String,
    local_order: u64,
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
        })
    }
}

impl WireItem {
    fn from_item(item: ItemId, slot: &OutboxItem) -> Self {
        let (deleted, counter, local) = match &slot.local {
            Presence::Deleted { counter } => (true, *counter, None),
            Presence::Live(entry) => (
                false,
                entry.fields.counter,
                Some(WireLive::from_live(entry)),
            ),
        };
        Self {
            base: slot.base.as_ref().map(WireLive::from_live),
            counter,
            deleted,
            item: ByteArray::new(item.0),
            local,
        }
    }

    fn into_item(self) -> Result<(ItemId, OutboxItem), VaultError> {
        let local = if self.deleted {
            Presence::Deleted {
                counter: self.counter,
            }
        } else {
            Presence::Live(Box::new(
                self.local.ok_or(VaultError::Malformed)?.into_live()?,
            ))
        };
        Ok((
            ItemId(self.item.into_array()),
            OutboxItem {
                base: self.base.map(WireLive::into_live).transpose()?,
                local,
            },
        ))
    }
}

impl WireLive {
    fn from_live(entry: &LiveEntry) -> Self {
        let clock = entry.clock;
        Self {
            account: entry.fields.account.clone(),
            algorithm: entry.fields.secret.algorithm.name().to_owned(),
            clocks: [
                clock.secret,
                clock.counter,
                clock.issuer,
                clock.account,
                clock.name,
                clock.icon,
                clock.tags,
                clock.domains,
                clock.folder,
                clock.favourite,
                clock.order,
                clock.trashed,
            ]
            .into_iter()
            .map(WireStamp::from_hlc)
            .collect(),
            conflicts: entry
                .fields
                .conflicts
                .iter()
                .map(WireFieldConflict::from_conflict)
                .collect(),
            counter: entry.fields.counter,
            created: entry.fields.created,
            digits: entry.fields.secret.digits.get(),
            domains: entry.fields.domains.clone(),
            favourite: entry.fields.favourite,
            folder: entry.fields.folder.map(|folder| ByteArray::new(folder.0)),
            hotp: entry.fields.secret.hotp,
            icon: entry.fields.icon.clone(),
            issuer: entry.fields.issuer.clone(),
            name: entry.fields.name.clone(),
            order: entry.fields.order,
            period: entry.fields.secret.period,
            secret: ByteBuf::from(entry.fields.secret.secret.clone()),
            tags: entry.fields.tags.clone(),
            trashed: entry.fields.trashed,
            updated: entry.fields.updated,
            version: entry.version,
        }
    }

    fn into_live(self) -> Result<LiveEntry, VaultError> {
        if self.clocks.len() != 12 {
            return Err(VaultError::Malformed);
        }
        let mut stamps = self.clocks.iter().map(WireStamp::hlc);
        let clock = FieldClock {
            secret: stamps.next().unwrap()?,
            counter: stamps.next().unwrap()?,
            issuer: stamps.next().unwrap()?,
            account: stamps.next().unwrap()?,
            name: stamps.next().unwrap()?,
            icon: stamps.next().unwrap()?,
            tags: stamps.next().unwrap()?,
            domains: stamps.next().unwrap()?,
            folder: stamps.next().unwrap()?,
            favourite: stamps.next().unwrap()?,
            order: stamps.next().unwrap()?,
            trashed: stamps.next().unwrap()?,
        };
        Ok(LiveEntry {
            fields: Fields {
                secret: SecretMaterial {
                    hotp: self.hotp,
                    period: self.period,
                    secret: self.secret.into_vec(),
                    algorithm: Algorithm::from_name(&self.algorithm)
                        .ok_or(VaultError::InvalidField)?,
                    digits: Digits::new(self.digits).ok_or(VaultError::InvalidField)?,
                },
                counter: self.counter,
                issuer: self.issuer,
                account: self.account,
                name: self.name,
                icon: self.icon,
                tags: self.tags,
                domains: self.domains,
                folder: self.folder.map(|folder| ItemId(folder.into_array())),
                favourite: self.favourite,
                order: self.order,
                trashed: self.trashed,
                conflicts: self
                    .conflicts
                    .into_iter()
                    .map(WireFieldConflict::into_conflict)
                    .collect::<Result<_, _>>()?,
                created: self.created,
                updated: self.updated,
            },
            clock,
            version: self.version,
        })
    }
}

impl WireFieldConflict {
    fn from_conflict(conflict: &FieldConflict) -> Self {
        let stamp = WireStamp::from_hlc(conflict.hlc);
        Self {
            device: stamp.device,
            field: conflict.field.name().to_owned(),
            logical: stamp.logical,
            ms: stamp.ms,
            text: conflict.text.clone(),
            texts: conflict.texts.clone(),
        }
    }

    fn into_conflict(self) -> Result<FieldConflict, VaultError> {
        Ok(FieldConflict {
            field: TextField::parse(&self.field)?,
            text: self.text,
            texts: self.texts,
            hlc: WireStamp {
                device: self.device,
                logical: self.logical,
                ms: self.ms,
            }
            .hlc()?,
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
            local_device: local.device,
            local_logical: local.logical,
            local_ms: local.ms,
            local_name: delta.local.name.clone(),
            local_order: delta.local.order,
        }
    }

    fn into_delta(self) -> Result<MetaDelta, VaultError> {
        Ok(MetaDelta {
            base: VaultMeta {
                name: self.base_name,
                order: self.base_order,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceId, ID_LEN};
    use proptest::prelude::*;

    const HOTP: ItemId = ItemId([0x10; ID_LEN]);
    const TOTP: ItemId = ItemId([0x20; ID_LEN]);
    const FOLDER: ItemId = ItemId([0x30; ID_LEN]);
    const MISSING_FOLDER: ItemId = ItemId([0x31; ID_LEN]);

    fn device(byte: u8) -> DeviceId {
        DeviceId([byte; ID_LEN])
    }

    fn hlc(ms: u64, byte: u8) -> Hlc {
        Hlc::new(ms, 0, device(byte))
    }

    fn secret(byte: u8) -> SecretMaterial {
        SecretMaterial {
            hotp: byte == 1,
            period: 30,
            secret: vec![byte; 16],
            algorithm: Algorithm::Sha1,
            digits: Digits::DEFAULT,
        }
    }

    fn entry(byte: u8, counter: u64, stamp: Hlc) -> LiveEntry {
        LiveEntry {
            fields: Fields {
                secret: secret(byte),
                counter,
                issuer: Some("GitHub".to_owned()),
                account: "luna".to_owned(),
                name: None,
                icon: None,
                tags: Vec::new(),
                domains: Vec::new(),
                folder: None,
                favourite: None,
                order: 0,
                trashed: None,
                conflicts: Vec::new(),
                created: 10,
                updated: 10,
            },
            clock: FieldClock::at(stamp),
            version: 1,
        }
    }

    fn live(byte: u8, counter: u64, stamp: Hlc) -> Presence {
        Presence::Live(Box::new(entry(byte, counter, stamp)))
    }

    fn meta(name: &str, order: u64, stamp: Hlc) -> VaultMeta {
        VaultMeta {
            name: name.to_owned(),
            order,
            hlc: stamp,
        }
    }

    fn one(item: ItemId, presence: Presence) -> BTreeMap<ItemId, Presence> {
        BTreeMap::from([(item, presence)])
    }

    fn merge_one(
        base: Option<&LiveEntry>,
        local: &Presence,
        remote: Option<&Presence>,
        auth: Option<u64>,
    ) -> Rebased {
        let base_meta = meta("Personal", 0, hlc(1, 1));
        let mut ids = 0x80u8;
        rebase(
            &BTreeMap::from([(
                HOTP,
                OutboxItem {
                    base: base.cloned(),
                    local: local.clone(),
                },
            )]),
            &remote
                .map(|remote| one(HOTP, remote.clone()))
                .unwrap_or_default(),
            &BTreeSet::from([FOLDER]),
            MetaSides {
                base: &base_meta,
                local: &base_meta,
                remote: &base_meta,
            },
            auth,
            &mut || {
                ids += 1;
                ItemId([ids; ID_LEN])
            },
        )
    }

    #[test]
    fn the_hotp_counter_never_decreases() {
        let base = entry(1, 3, hlc(10, 1));
        let mut local = base.clone();
        local.fields.counter = 4;
        local.clock.counter = hlc(20, 1);
        let mut remote = base.clone();
        remote.fields.counter = 9;
        remote.clock.counter = hlc(15, 2);
        let merged = merge_one(
            Some(&base),
            &Presence::Live(Box::new(local.clone())),
            Some(&Presence::Live(Box::new(remote.clone()))),
            None,
        );
        let Presence::Live(entry) = &merged.entries[&HOTP] else {
            panic!("entry dropped");
        };
        assert_eq!(entry.fields.counter, 9);
        let swapped = merge_one(
            Some(&base),
            &Presence::Live(Box::new(remote)),
            Some(&Presence::Live(Box::new(local))),
            None,
        );
        let Presence::Live(entry) = &swapped.entries[&HOTP] else {
            panic!("entry dropped");
        };
        assert_eq!(entry.fields.counter, 9);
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
        let base = entry(1, 2, hlc(authenticated, 1));
        let local = base.clone();
        let mut remote = base.clone();
        remote.fields.name = Some("Remote".to_owned());
        remote.fields.counter = 50;
        remote.fields.secret = secret(9);
        remote.clock = FieldClock::at(hlc(ahead, 2));
        remote.fields.account = "other".to_owned();
        let merged = merge_one(
            Some(&base),
            &Presence::Live(Box::new(local)),
            Some(&Presence::Live(Box::new(remote))),
            Some(authenticated),
        );
        let Presence::Live(entry) = &merged.entries[&HOTP] else {
            panic!("entry dropped");
        };
        assert_eq!(entry.fields.name, None);
        assert_eq!(entry.fields.counter, 2);
        assert_eq!(entry.fields.secret, secret(1));
        assert_eq!(entry.fields.account, "luna");
        assert!(entry.fields.conflicts.is_empty());
    }

    #[test]
    fn a_counter_only_change_never_revives_a_deleted_entry() {
        let base = entry(1, 4, hlc(10, 1));
        let mut local = base.clone();
        local.fields.counter = 8;
        local.clock.counter = hlc(30, 1);
        let merged = merge_one(
            Some(&base),
            &Presence::Live(Box::new(local)),
            Some(&Presence::Deleted { counter: 4 }),
            None,
        );
        assert_eq!(merged.entries[&HOTP], Presence::Deleted { counter: 8 });
        assert!(
            !merged
                .flags
                .iter()
                .any(|flag| flag.kind == FlagKind::Revived)
        );
        let revived = merge_one(
            Some(&base),
            &Presence::Deleted { counter: 4 },
            Some(&Presence::Live(Box::new({
                let mut edited = base.clone();
                edited.fields.name = Some("Kept".to_owned());
                edited.clock.name = hlc(40, 2);
                edited
            }))),
            None,
        );
        let Presence::Live(entry) = &revived.entries[&HOTP] else {
            panic!("edit lost to delete");
        };
        assert_eq!(entry.fields.name.as_deref(), Some("Kept"));
        assert!(
            revived
                .flags
                .iter()
                .any(|flag| flag.kind == FlagKind::Revived)
        );
    }

    #[test]
    fn a_secret_changed_on_both_sides_is_kept_twice() {
        let base = entry(1, 1, hlc(10, 1));
        let mut local = base.clone();
        local.fields.secret = secret(2);
        local.clock.secret = hlc(20, 1);
        let mut remote = base.clone();
        remote.fields.secret = secret(3);
        remote.clock.secret = hlc(30, 2);
        let merged = merge_one(
            Some(&base),
            &Presence::Live(Box::new(local)),
            Some(&Presence::Live(Box::new(remote))),
            None,
        );
        let secrets = secrets_of(&merged.entries);
        assert!(secrets.contains(&secret(2)));
        assert!(secrets.contains(&secret(3)));
        assert_eq!(
            merged
                .flags
                .iter()
                .filter(|flag| flag.kind == FlagKind::SecretSplit)
                .count(),
            2
        );
    }

    #[test]
    fn trash_follows_the_hlc_and_a_deleted_folder_clears() {
        let base = entry(1, 1, hlc(10, 1));
        let mut local = base.clone();
        local.fields.trashed = Some(5);
        local.clock.trashed = hlc(20, 1);
        local.fields.name = Some("Local".to_owned());
        local.clock.name = hlc(20, 1);
        local.fields.folder = Some(FOLDER);
        local.clock.folder = hlc(12, 1);
        let mut remote = base.clone();
        remote.fields.trashed = None;
        remote.clock.trashed = hlc(40, 2);
        remote.fields.folder = Some(MISSING_FOLDER);
        remote.clock.folder = hlc(40, 2);
        let merged = merge_one(
            Some(&base),
            &Presence::Live(Box::new(local)),
            Some(&Presence::Live(Box::new(remote))),
            None,
        );
        let Presence::Live(entry) = &merged.entries[&HOTP] else {
            panic!("entry dropped");
        };
        assert_eq!(entry.fields.trashed, None);
        assert_eq!(entry.fields.name.as_deref(), Some("Local"));
        assert_eq!(entry.fields.folder, None);
    }

    #[test]
    fn rebase_keeps_a_create_revives_an_edit_and_drops_a_pruned_item() {
        let base_entry = entry(1, 1, hlc(10, 1));
        let created = entry(4, 0, hlc(50, 1));
        let mut edited = base_entry.clone();
        edited.fields.issuer = Some("Lab".to_owned());
        edited.clock.issuer = hlc(60, 1);
        let base_meta = meta("Personal", 0, hlc(10, 1));
        let mut local_meta = base_meta.clone();
        local_meta.name = "Renamed".to_owned();
        local_meta.hlc = hlc(70, 1);
        let mut remote_meta = base_meta.clone();
        remote_meta.order = 2;
        remote_meta.hlc = hlc(40, 2);
        let outbox = BTreeMap::from([
            (
                ItemId([0x41; ID_LEN]),
                OutboxItem {
                    base: None,
                    local: Presence::Live(Box::new(created.clone())),
                },
            ),
            (
                HOTP,
                OutboxItem {
                    base: Some(base_entry.clone()),
                    local: Presence::Live(Box::new(edited)),
                },
            ),
        ]);
        let snapshot = BTreeMap::from([(TOTP, Presence::Live(Box::new(entry(5, 0, hlc(10, 2)))))]);
        let rebased = rebase(
            &outbox,
            &snapshot,
            &BTreeSet::new(),
            MetaSides {
                base: &base_meta,
                local: &local_meta,
                remote: &remote_meta,
            },
            None,
            &mut || ItemId([0x99; ID_LEN]),
        );
        assert!(matches!(
            rebased.entries.get(&ItemId([0x41; ID_LEN])),
            Some(Presence::Live(_))
        ));
        assert!(
            rebased
                .flags
                .iter()
                .any(|flag| { flag.item == HOTP && flag.kind == FlagKind::Revived })
        );
        let Presence::Live(entry) = &rebased.entries[&HOTP] else {
            panic!("edit lost");
        };
        assert_eq!(entry.fields.issuer.as_deref(), Some("Lab"));
        assert!(rebased.entries.contains_key(&TOTP));
        assert!(!rebased.entries.contains_key(&ItemId([0x99; ID_LEN])));
        assert_eq!(rebased.meta.name, "Renamed");
        assert_eq!(rebased.meta.order, 0);
    }

    #[test]
    fn vault_delete_against_later_adds_moves_entries_to_trash() {
        let mut added = entry(1, 1, hlc(10, 1));
        added.fields.folder = Some(FOLDER);
        let (moved, flagged) = rerun_vault_delete(&[added], 80);
        assert_eq!(flagged, Some(FlagKind::VaultEntriesMoved));
        assert_eq!(moved[0].fields.folder, None);
        assert_eq!(moved[0].fields.trashed, Some(80));
        let (none, flagged) = rerun_vault_delete(&[], 80);
        assert_eq!(flagged, None);
        assert!(none.is_empty());
    }

    fn secrets_of(entries: &BTreeMap<ItemId, Presence>) -> Vec<SecretMaterial> {
        entries
            .values()
            .filter_map(|presence| match presence {
                Presence::Live(entry) => Some(entry.fields.secret.clone()),
                Presence::Deleted { .. } => None,
            })
            .collect()
    }

    #[derive(Clone, Copy, Debug)]
    enum Op {
        Name,
        Issuer,
        Account,
        Tags,
        Icon,
        Trash,
        Untrash,
        Favourite,
        Order,
        Counter,
        Delete,
        Create,
        Folder,
        MetaName,
        MetaOrder,
        Secret,
        Algorithm,
        Digits,
        Period,
    }

    const OPS: [Op; 19] = [
        Op::Name,
        Op::Issuer,
        Op::Account,
        Op::Tags,
        Op::Icon,
        Op::Trash,
        Op::Untrash,
        Op::Favourite,
        Op::Order,
        Op::Counter,
        Op::Delete,
        Op::Create,
        Op::Folder,
        Op::MetaName,
        Op::MetaOrder,
        Op::Secret,
        Op::Algorithm,
        Op::Digits,
        Op::Period,
    ];

    #[derive(Clone, Debug)]
    struct Sim {
        entries: BTreeMap<ItemId, Presence>,
        meta: VaultMeta,
    }

    fn ancestor() -> Sim {
        let stamp = hlc(1_000, 9);
        Sim {
            entries: BTreeMap::from([(HOTP, live(1, 1, stamp)), (TOTP, live(2, 0, stamp))]),
            meta: meta("Personal", 0, stamp),
        }
    }

    fn fork(ancestor: &Sim, replica: u8, ops: &[Op]) -> Sim {
        let mut sim = ancestor.clone();
        for (step, op) in ops.iter().enumerate() {
            apply(&mut sim, replica, u32::try_from(step).unwrap(), *op);
        }
        sim
    }

    fn apply(sim: &mut Sim, replica: u8, step: u32, op: Op) {
        let stamp = hlc(10_000 + u64::from(replica) * 100 + u64::from(step), replica);
        let item = if step.is_multiple_of(2) { HOTP } else { TOTP };
        match op {
            Op::MetaName => {
                sim.meta.name = format!("Vault{replica}");
                sim.meta.hlc = stamp;
            }
            Op::MetaOrder => {
                sim.meta.order = u64::from(replica) + 1;
                sim.meta.hlc = stamp;
            }
            Op::Create => {
                let mut id = [0x50; ID_LEN];
                id[0] = replica;
                id[1] = u8::try_from(step).unwrap_or(0);
                sim.entries
                    .insert(ItemId(id), live(replica.wrapping_add(3), 0, stamp));
            }
            Op::Delete => {
                if let Some(Presence::Live(entry)) = sim.entries.get(&item) {
                    let counter = entry.fields.counter;
                    sim.entries.insert(item, Presence::Deleted { counter });
                }
            }
            other => {
                let Some(Presence::Live(entry)) = sim.entries.get_mut(&item) else {
                    return;
                };
                match other {
                    Op::Name => {
                        entry.fields.name = Some(format!("n{replica}"));
                        entry.clock.name = stamp;
                    }
                    Op::Issuer => {
                        entry.fields.issuer = Some(format!("i{replica}"));
                        entry.clock.issuer = stamp;
                    }
                    Op::Account => {
                        entry.fields.account = format!("a{replica}");
                        entry.clock.account = stamp;
                    }
                    Op::Tags => {
                        entry.fields.tags = vec![format!("t{replica}")];
                        entry.clock.tags = stamp;
                    }
                    Op::Icon => {
                        entry.fields.icon = Some(format!("c{replica}"));
                        entry.clock.icon = stamp;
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
                    Op::Counter if entry.fields.secret.hotp => {
                        entry.fields.counter =
                            entry.fields.counter.saturating_add(1 + u64::from(replica));
                        entry.clock.counter = stamp;
                    }
                    Op::Folder => {
                        entry.fields.folder = Some(if step.is_multiple_of(4) {
                            MISSING_FOLDER
                        } else {
                            FOLDER
                        });
                        entry.clock.folder = stamp;
                    }
                    Op::Secret => {
                        let tag = u8::try_from(step).unwrap_or(0);
                        entry.fields.secret.secret =
                            vec![replica.wrapping_add(0x40), tag, 1, 2, 3, 4, 5, 6, 7, 8];
                        entry.clock.secret = stamp;
                    }
                    Op::Algorithm => {
                        entry.fields.secret.algorithm = match (replica + (step as u8)) % 3 {
                            0 => Algorithm::Sha1,
                            1 => Algorithm::Sha256,
                            _ => Algorithm::Sha512,
                        };
                        entry.clock.secret = stamp;
                    }
                    Op::Digits => {
                        let digits = 6 + ((replica + (step as u8)) % 3);
                        entry.fields.secret.digits = Digits::new(digits).unwrap();
                        entry.clock.secret = stamp;
                    }
                    Op::Period if !entry.fields.secret.hotp => {
                        entry.fields.secret.period = match (replica + (step as u8)) % 3 {
                            0 => 15,
                            1 => 60,
                            _ => 45,
                        };
                        entry.clock.secret = stamp;
                    }
                    Op::Counter
                    | Op::Period
                    | Op::Create
                    | Op::Delete
                    | Op::MetaName
                    | Op::MetaOrder => {}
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
        let mut outbox = BTreeMap::new();
        for id in ids {
            let before = base.entries.get(&id);
            let after = local.entries.get(&id);
            if before == after {
                continue;
            }
            let base_entry = match before {
                Some(Presence::Live(entry)) => Some((**entry).clone()),
                _ => None,
            };
            let local = after.cloned().unwrap_or(Presence::Deleted { counter: 0 });
            outbox.insert(
                id,
                OutboxItem {
                    base: base_entry,
                    local,
                },
            );
        }
        outbox
    }

    fn sync_sequence(order: &[&Sim], ancestor: &Sim, folders: &BTreeSet<ItemId>) -> Rebased {
        let mut entries = order[0].entries.clone();
        let mut meta = order[0].meta.clone();
        let mut next = 0x90u8;
        for replica in &order[1..] {
            let outbox = diff(ancestor, replica);
            let rebased = rebase(
                &outbox,
                &entries,
                folders,
                MetaSides {
                    base: &ancestor.meta,
                    local: &replica.meta,
                    remote: &meta,
                },
                None,
                &mut || {
                    next += 1;
                    ItemId([next; ID_LEN])
                },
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

    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
    struct SecretKey {
        hotp: bool,
        period: u32,
        secret: Vec<u8>,
        algorithm: &'static str,
        digits: u8,
    }

    fn secret_key(material: &SecretMaterial) -> SecretKey {
        SecretKey {
            hotp: material.hotp,
            period: material.period,
            secret: material.secret.clone(),
            algorithm: material.algorithm.name(),
            digits: material.digits.get(),
        }
    }

    #[derive(PartialEq, Eq, PartialOrd, Ord, Debug)]
    #[allow(clippy::large_enum_variant)]
    enum Canon {
        Live {
            secret: SecretKey,
            counter: u64,
            issuer: Option<String>,
            account: String,
            name: Option<String>,
            icon: Option<String>,
            tags: Vec<String>,
            domains: Vec<String>,
            folder: Option<ItemId>,
            favourite: Option<u64>,
            order: u64,
            trashed: Option<u64>,
        },
        Deleted {
            counter: u64,
        },
    }

    fn canon(presence: &Presence) -> Canon {
        match presence {
            Presence::Deleted { counter } => Canon::Deleted { counter: *counter },
            Presence::Live(entry) => Canon::Live {
                secret: secret_key(&entry.fields.secret),
                counter: entry.fields.counter,
                issuer: entry.fields.issuer.clone(),
                account: entry.fields.account.clone(),
                name: entry.fields.name.clone(),
                icon: entry.fields.icon.clone(),
                tags: entry.fields.tags.clone(),
                domains: entry.fields.domains.clone(),
                folder: entry.fields.folder,
                favourite: entry.fields.favourite,
                order: entry.fields.order,
                trashed: entry.fields.trashed,
            },
        }
    }

    fn project(
        rebased: &Rebased,
        original: &BTreeSet<ItemId>,
    ) -> (BTreeMap<ItemId, Canon>, Vec<Canon>, VaultMeta) {
        let mut known = BTreeMap::new();
        let mut spawned = Vec::new();
        for (id, presence) in &rebased.entries {
            if original.contains(id) {
                known.insert(*id, canon(presence));
            } else if let Presence::Live(_) = presence {
                spawned.push(canon(presence));
            }
        }
        spawned.sort();
        (known, spawned, rebased.meta.clone())
    }

    fn live_secret_keys(entries: &BTreeMap<ItemId, Presence>) -> BTreeSet<SecretKey> {
        entries
            .values()
            .filter_map(|presence| match presence {
                Presence::Live(entry) => Some(secret_key(&entry.fields.secret)),
                Presence::Deleted { .. } => None,
            })
            .collect()
    }

    fn secret_split_items(ancestor: &Sim, replicas: &[&Sim]) -> BTreeSet<ItemId> {
        let mut splits = BTreeSet::new();
        for (id, base_presence) in &ancestor.entries {
            let Presence::Live(base) = base_presence else {
                continue;
            };
            let mut changed = BTreeSet::new();
            for replica in replicas {
                if let Some(Presence::Live(entry)) = replica.entries.get(id)
                    && entry.fields.secret != base.fields.secret
                {
                    changed.insert(secret_key(&entry.fields.secret));
                }
            }
            if changed.len() >= 2 {
                splits.insert(*id);
            }
        }
        splits
    }

    fn required_secrets(ancestor: &Sim, replicas: &[&Sim]) -> BTreeSet<SecretKey> {
        let mut required = BTreeSet::new();
        for replica in replicas {
            for (id, presence) in &replica.entries {
                let Presence::Live(entry) = presence else {
                    continue;
                };
                match ancestor.entries.get(id) {
                    Some(Presence::Live(base)) => {
                        if entry.fields.secret != base.fields.secret {
                            required.insert(secret_key(&entry.fields.secret));
                        } else {
                            let replaced = replicas.iter().any(|other| {
                                matches!(
                                    other.entries.get(id),
                                    Some(Presence::Live(other_entry))
                                        if other_entry.fields.secret != base.fields.secret
                                )
                            });
                            let any_deleted = replicas.iter().any(|other| {
                                matches!(other.entries.get(id), Some(Presence::Deleted { .. }))
                            });
                            if !replaced && (!any_deleted || user_edit(Some(base), entry)) {
                                required.insert(secret_key(&entry.fields.secret));
                            }
                        }
                    }
                    _ => {
                        required.insert(secret_key(&entry.fields.secret));
                    }
                }
            }
        }
        required
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn two_and_three_replicas_converge(
            left in prop::collection::vec(0u8..19, 0..8),
            middle in prop::collection::vec(0u8..19, 0..8),
            right in prop::collection::vec(0u8..19, 0..8),
        ) {
            let ancestor = ancestor();
            let folders = BTreeSet::from([FOLDER]);
            let replicas = [
                fork(&ancestor, 1, &left.iter().map(|op| OPS[usize::from(*op)]).collect::<Vec<_>>()),
                fork(&ancestor, 2, &middle.iter().map(|op| OPS[usize::from(*op)]).collect::<Vec<_>>()),
                fork(&ancestor, 3, &right.iter().map(|op| OPS[usize::from(*op)]).collect::<Vec<_>>()),
            ];
            for (a, b) in [(0, 1), (0, 2), (1, 2)] {
                let mut pair_ids = BTreeSet::new();
                pair_ids.extend(replicas[a].entries.keys().copied());
                pair_ids.extend(replicas[b].entries.keys().copied());
                let ab = sync_sequence(&[&replicas[a], &replicas[b]], &ancestor, &folders);
                let ba = sync_sequence(&[&replicas[b], &replicas[a]], &ancestor, &folders);
                prop_assert_eq!(project(&ab, &pair_ids), project(&ba, &pair_ids));
                let present = live_secret_keys(&ab.entries);
                for secret in required_secrets(&ancestor, &[&replicas[a], &replicas[b]]) {
                    prop_assert!(present.contains(&secret));
                }
            }
            let mut original = BTreeSet::new();
            for replica in &replicas {
                original.extend(replica.entries.keys().copied());
            }
            let orders = [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ];
            let merged: Vec<Rebased> = orders
                .into_iter()
                .map(|order| {
                    sync_sequence(
                        &[&replicas[order[0]], &replicas[order[1]], &replicas[order[2]]],
                        &ancestor,
                        &folders,
                    )
                })
                .collect();
            let splits = secret_split_items(&ancestor, &[&replicas[0], &replicas[1], &replicas[2]]);
            let expected = project(&merged[0], &original);
            let expected_secrets = live_secret_keys(&merged[0].entries);
            for rebased in &merged[1..] {
                if splits.is_empty() {
                    prop_assert_eq!(&project(rebased, &original), &expected);
                } else {
                    prop_assert_eq!(&rebased.meta, &merged[0].meta);
                    prop_assert_eq!(live_secret_keys(&rebased.entries), expected_secrets.clone());
                    for id in &original {
                        if splits.contains(id) {
                            let winner = |map: &BTreeMap<ItemId, Presence>| match map.get(id) {
                                Some(Presence::Live(entry)) => Some(secret_key(&entry.fields.secret)),
                                _ => None,
                            };
                            prop_assert_eq!(winner(&rebased.entries), winner(&merged[0].entries));
                        } else {
                            prop_assert_eq!(
                                rebased.entries.get(id).map(canon),
                                merged[0].entries.get(id).map(canon)
                            );
                        }
                    }
                }
            }
            let required = required_secrets(&ancestor, &[&replicas[0], &replicas[1], &replicas[2]]);
            for rebased in &merged {
                let present = live_secret_keys(&rebased.entries);
                for secret in &required {
                    prop_assert!(present.contains(secret));
                }
                for replica in &replicas {
                    if let Some(Presence::Live(local)) = replicas_hotp(replica)
                        && let Some(Presence::Live(merged_entry)) = rebased.entries.get(&HOTP)
                        && local.fields.secret == merged_entry.fields.secret
                    {
                        prop_assert!(merged_entry.fields.counter >= local.fields.counter);
                    }
                }
            }
        }
    }

    fn replicas_hotp(sim: &Sim) -> Option<&Presence> {
        sim.entries.get(&HOTP)
    }
}
