use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use obsidian_crypto::Plaintext;
use obsidian_sync::Client;
use obsidian_sync::attachment::{
    AttachmentList, AttachmentStatus, PART_CHUNKS, create_request, delete_request,
    download_part_request, list_request, part_from_cbor, status_request, upload_part_request,
};
use obsidian_sync::session::{HttpRequest, Session, stamp};
use obsidian_vault::{
    Attachment, AttachmentId, CHUNK_LEN, ItemId, MAX_ATTACHMENT_LEN, MAX_ATTACHMENTS,
    MAX_RESEAL_ATTEMPTS, RecordEdit, SEALED_CHUNK_LEN, VaultId, VaultStore,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::server::{expect_ok, linked};
use super::{Reply, count, date_time, find_item, hex, unix_now};
use crate::error::CliError;
use crate::net::http::Http;
use crate::paths::create_private;

const UNREFERENCED_GRACE_SECS: u64 = 24 * 3600;

fn hash_file(file: &mut File) -> Result<(u64, [u8; 32]), CliError> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; CHUNK_LEN];
    let mut size = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }
    Ok((size, hasher.finalize().into()))
}

fn send(http: &Http, request: &obsidian_sync::ClientRequest) -> Result<Vec<u8>, CliError> {
    expect_ok(http.exchange(HttpRequest::from_client(request))?)
}

fn status(
    client: &Client,
    store: &VaultStore,
    http: &Http,
    id: AttachmentId,
) -> Result<AttachmentStatus, CliError> {
    Ok(AttachmentStatus::from_cbor(&send(
        http,
        &status_request(client, store, id, stamp()?)?,
    )?)?)
}

fn reserve(
    client: &Client,
    store: &VaultStore,
    http: &Http,
    sealed: u64,
) -> Result<AttachmentId, CliError> {
    let reserved = AttachmentStatus::from_cbor(&send(
        http,
        &create_request(client, store, sealed, stamp()?)?,
    )?)?;
    if store.attachments_in_use().contains(&reserved.id) {
        return Err(CliError::Server(
            "the server reserved an attachment id this vault already uses".to_owned(),
        ));
    }
    Ok(reserved.id)
}

pub fn damaged() -> CliError {
    CliError::Damaged("the server sent a damaged attachment".to_owned())
}

fn pick<'a>(
    store: &'a VaultStore,
    vault: VaultId,
    item: ItemId,
    wanted: &str,
) -> Result<&'a Attachment, CliError> {
    let wanted_lower = wanted.to_lowercase();
    let record = store.item(vault, item)?;
    let by_name: Vec<_> = record
        .attachments()
        .iter()
        .filter(|attachment| attachment.name() == wanted)
        .collect();
    let found = if by_name.is_empty() {
        record
            .attachments()
            .iter()
            .filter(|attachment| {
                wanted.len() >= 4 && hex(attachment.id().0).starts_with(&wanted_lower)
            })
            .collect()
    } else {
        by_name
    };
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err(CliError::NotFound(format!("attachment {wanted}"))),
        _ => Err(CliError::Ambiguous(wanted.to_owned())),
    }
}

fn stop_after(uploaded: u64) -> Result<(), CliError> {
    stop_at("OBSIDIAN_TEST_STOP_AFTER_PARTS", uploaded)
}

fn stop_at(variable: &str, reached: u64) -> Result<(), CliError> {
    #[cfg(debug_assertions)]
    if std::env::var(variable).ok() == Some(reached.to_string()) {
        return Err(CliError::Invalid("stopped for the test".to_owned()));
    }
    let _ = (variable, reached);
    Ok(())
}

fn upload(
    client: &Client,
    store: &VaultStore,
    http: &Http,
    attachment: &Attachment,
    file: &mut File,
) -> Result<(), CliError> {
    let mut buffer = vec![0; CHUNK_LEN];
    for (uploaded, part) in (1..).zip(status(client, store, http, attachment.id())?.missing()) {
        let first = part * PART_CHUNKS;
        let last = (first + PART_CHUNKS).min(attachment.chunks());
        file.seek(SeekFrom::Start(first * CHUNK_LEN as u64))?;
        let mut sealed = Vec::new();
        for index in first..last {
            let len = attachment.chunk_plaintext_len(index)?;
            file.read_exact(&mut buffer[..len])?;
            sealed.extend(attachment.seal_chunk(index, &buffer[..len])?);
        }
        let request = upload_part_request(client, store, attachment.id(), part, &sealed, stamp()?)?;
        send(http, &request)?;
        stop_after(uploaded)?;
    }
    Ok(())
}

pub fn attach(
    store: &mut VaultStore,
    item: &str,
    path: &Path,
    name: Option<&str>,
) -> Result<Reply, CliError> {
    let (vault, id) = find_item(store, item)?;
    let (mut client, http) = linked(store)?;
    let name = match name {
        Some(name) => name.to_owned(),
        None => path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| CliError::Invalid("give the attachment a name with --name".to_owned()))?
            .to_owned(),
    };
    let mut file = File::open(path)?;
    let (size, sha256) = hash_file(&mut file)?;
    if size > MAX_ATTACHMENT_LEN {
        return Err(CliError::Invalid(
            "the file is too large to attach".to_owned(),
        ));
    }
    let record = store.item(vault, id)?;
    if record.trashed().is_some() {
        return Err(CliError::Invalid(
            "restore the item from the trash before attaching files".to_owned(),
        ));
    }
    let resumed = record
        .attachments()
        .iter()
        .find(|attachment| {
            attachment.name() == name && attachment.size() == size && *attachment.sha256() == sha256
        })
        .cloned();
    if resumed.is_none() && record.attachments().len() >= MAX_ATTACHMENTS {
        return Err(CliError::Invalid(format!(
            "an item holds at most {MAX_ATTACHMENTS} attachments"
        )));
    }
    let attachment = match resumed.clone() {
        Some(attachment) => attachment,
        None => {
            let reserved = reserve(&client, store, &http, obsidian_vault::sealed_len(size))?;
            let attachment = Attachment::new(reserved, &name, size, sha256, unix_now())?;
            store.edit_item(vault, id, RecordEdit::Attach(attachment.clone()))?;
            attachment
        }
    };
    Session::new(&http).sync(&mut client, store)?;
    upload(&client, store, &http, &attachment, &mut file)?;
    let verb = if resumed.is_some() {
        "Finished"
    } else {
        "Attached"
    };
    Ok(Reply::new(
        format!(
            "{verb} {name} ({}, {size} bytes) on {}\n",
            hex(attachment.id().0),
            hex(id.0)
        ),
        json!({"item": hex(id.0), "id": hex(attachment.id().0), "name": name, "size": size, "resumed": resumed.is_some()}),
    ))
}

pub fn list(store: &VaultStore, item: &str) -> Result<Reply, CliError> {
    let (vault, id) = find_item(store, item)?;
    let record = store.item(vault, id)?;
    let text = match record.attachments() {
        [] => "No attachments\n".to_owned(),
        attachments => attachments
            .iter()
            .map(|attachment| {
                format!(
                    "{}  {}  {} bytes  {}\n",
                    hex(attachment.id().0),
                    attachment.name(),
                    attachment.size(),
                    date_time(attachment.added())
                )
            })
            .collect(),
    };
    Ok(Reply::new(
        text,
        Value::Array(summaries(record.attachments())),
    ))
}

pub fn summaries(attachments: &[Attachment]) -> Vec<Value> {
    attachments
        .iter()
        .map(|attachment| {
            json!({
                "id": hex(attachment.id().0),
                "name": attachment.name(),
                "size": attachment.size(),
                "added": attachment.added(),
            })
        })
        .collect()
}

pub fn open_part(
    attachment: &Attachment,
    part: u64,
    sealed: &[u8],
) -> Result<Vec<Plaintext>, CliError> {
    let first = part * PART_CHUNKS;
    let expected = (attachment.chunks() - first).min(PART_CHUNKS) as usize * SEALED_CHUNK_LEN;
    if sealed.len() != expected {
        return Err(damaged());
    }
    (first..)
        .zip(sealed.chunks(SEALED_CHUNK_LEN))
        .map(|(index, chunk)| attachment.open_chunk(index, chunk))
        .collect::<Result<_, _>>()
        .map_err(|_| damaged())
}

fn read_parts(
    client: &Client,
    store: &VaultStore,
    http: &Http,
    attachment: &Attachment,
    mut each: impl FnMut(u64, &[Plaintext]) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let mut hasher = Sha256::new();
    let status = status(client, store, http, attachment.id())?;
    if !status.complete() {
        return Err(CliError::Server(
            "the attachment has not finished uploading; run `obsidian item attach` again on the device that added it".to_owned(),
        ));
    }
    if status.size != attachment.sealed_len() {
        return Err(damaged());
    }
    for part in 0..status.parts() {
        let request = download_part_request(client, store, attachment.id(), part, stamp()?)?;
        let sealed = part_from_cbor(&send(http, &request)?)?;
        let opened = open_part(attachment, part, &sealed)?;
        for plaintext in &opened {
            hasher.update(plaintext.as_bytes());
        }
        each(part, &opened)?;
    }
    if <[u8; 32]>::from(hasher.finalize()) != *attachment.sha256() {
        return Err(damaged());
    }
    Ok(())
}

fn write_out(
    client: &Client,
    store: &VaultStore,
    http: &Http,
    attachment: &Attachment,
    out: &mut File,
) -> Result<(), CliError> {
    read_parts(client, store, http, attachment, |_, opened| {
        for plaintext in opened {
            out.write_all(plaintext.as_bytes())?;
        }
        Ok(())
    })?;
    out.sync_all()?;
    Ok(())
}

pub fn download(
    store: &VaultStore,
    item: &str,
    wanted: &str,
    path: &Path,
) -> Result<Reply, CliError> {
    let (vault, id) = find_item(store, item)?;
    let attachment = pick(store, vault, id, wanted)?;
    let (client, http) = linked(store)?;
    let mut out = create_private(path)?;
    if let Err(error) = write_out(&client, store, &http, attachment, &mut out) {
        drop(out);
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(Reply::new(
        format!(
            "Saved {} ({} bytes) to {}\n",
            attachment.name(),
            attachment.size(),
            path.display()
        ),
        json!({"id": hex(attachment.id().0), "size": attachment.size(), "path": path}),
    ))
}

pub fn detach(store: &mut VaultStore, item: &str, wanted: &str) -> Result<Reply, CliError> {
    let (vault, id) = find_item(store, item)?;
    let attachment = pick(store, vault, id, wanted)?.id();
    let (mut client, http) = linked(store)?;
    store.edit_item(vault, id, RecordEdit::Detach(attachment))?;
    Session::new(&http).sync(&mut client, store)?;
    let removed = sweep(&client, store, &http, |candidate, _| {
        candidate == attachment
    })?;
    Ok(Reply::new(
        format!(
            "Removed attachment {} from {}\n",
            hex(attachment.0),
            hex(id.0)
        ),
        json!({"item": hex(id.0), "id": hex(attachment.0), "deleted_on_server": removed == 1}),
    ))
}

pub fn sweep(
    client: &Client,
    store: &VaultStore,
    http: &Http,
    wanted: impl Fn(AttachmentId, u64) -> bool,
) -> Result<usize, CliError> {
    let in_use: BTreeSet<AttachmentId> = store.attachments_in_use();
    let listed = AttachmentList::from_cbor(&send(http, &list_request(client, store, stamp()?)?)?)?;
    let mut removed = 0;
    for summary in listed.attachments {
        if in_use.contains(&summary.id) || !wanted(summary.id, summary.created) {
            continue;
        }
        send(http, &delete_request(client, store, summary.id, stamp()?)?)?;
        removed += 1;
    }
    Ok(removed)
}

pub fn sweep_unreferenced(
    client: &Client,
    store: &VaultStore,
    http: &Http,
) -> Result<String, CliError> {
    #[cfg(debug_assertions)]
    let grace = std::env::var("OBSIDIAN_TEST_ATTACHMENT_GRACE_SECS")
        .ok()
        .and_then(|secs| secs.parse().ok())
        .unwrap_or(UNREFERENCED_GRACE_SECS);
    #[cfg(not(debug_assertions))]
    let grace = UNREFERENCED_GRACE_SECS;
    let cutoff = unix_now().saturating_sub(grace);
    let removed = sweep(client, store, http, |_, created| created < cutoff)?;
    Ok(match removed {
        0 => String::new(),
        removed => format!("Deleted {} no item uses.\n", count(removed, "attachment")),
    })
}

fn copy_resealed(
    client: &Client,
    store: &VaultStore,
    http: &Http,
    old: &Attachment,
    new: &Attachment,
    uploaded: &mut u64,
) -> Result<(), CliError> {
    read_parts(client, store, http, old, |part, opened| {
        let mut sealed = Vec::new();
        for (index, plaintext) in (part * PART_CHUNKS..).zip(opened) {
            sealed.extend(new.seal_chunk(index, plaintext.as_bytes())?);
        }
        send(
            http,
            &upload_part_request(client, store, new.id(), part, &sealed, stamp()?)?,
        )?;
        *uploaded += 1;
        stop_after(*uploaded)
    })?;
    read_parts(client, store, http, new, |_, _| Ok(()))
}

pub fn discard(client: &Client, store: &VaultStore, http: &Http, id: AttachmentId) {
    let request = stamp()
        .map_err(CliError::from)
        .and_then(|stamp| Ok(delete_request(client, store, id, stamp)?));
    if let Ok(request) = request {
        let _ = send(http, &request);
    }
}

pub fn share_copies(
    client: &Client,
    store: &VaultStore,
    http: &Http,
    attachments: &[Attachment],
) -> Result<Vec<Attachment>, CliError> {
    let mut copies: Vec<Attachment> = Vec::new();
    let mut uploaded = 0;
    for old in attachments {
        let copied = reserve(client, store, http, old.sealed_len())
            .and_then(|id| Ok(old.rekeyed(id)?))
            .and_then(|new| {
                copies.push(new.clone());
                copy_resealed(client, store, http, old, &new, &mut uploaded)
            });
        if let Err(error) = copied {
            for copy in copies {
                discard(client, store, http, copy.id());
            }
            return Err(error);
        }
    }
    Ok(copies)
}

fn complete_blobs(
    client: &Client,
    store: &VaultStore,
    http: &Http,
) -> Result<BTreeSet<AttachmentId>, CliError> {
    let listed = AttachmentList::from_cbor(&send(http, &list_request(client, store, stamp()?)?)?)?;
    Ok(listed
        .attachments
        .iter()
        .filter(|summary| summary.complete)
        .map(|summary| summary.id)
        .collect())
}

fn retire(
    client: &Client,
    store: &mut VaultStore,
    http: &Http,
    old: AttachmentId,
) -> Result<(), CliError> {
    sweep(client, store, http, |id, _| id == old)?;
    store.retire_reseal(old)?;
    Ok(())
}

fn sync_swap(
    client: &mut Client,
    store: &mut VaultStore,
    http: &Http,
    swaps: u64,
) -> Result<(), CliError> {
    stop_at("OBSIDIAN_TEST_FAIL_SYNC_AFTER_SWAPS", swaps)?;
    Session::new(http).sync(client, store)?;
    Ok(())
}

#[derive(Debug, Default)]
pub struct Resealed {
    pub done: usize,
    pub waiting: usize,
    pub retrying: usize,
    pub failed: usize,
    pub lost: Vec<String>,
    pub error: Option<String>,
}

impl Resealed {
    fn stopped(error: &CliError) -> Self {
        Self {
            error: Some(error.to_string()),
            ..Self::default()
        }
    }

    pub fn json(&self) -> Value {
        json!({"resealed": self.done, "pending": self.waiting, "retrying": self.retrying, "failed": self.failed, "lost": self.lost, "error": self.error})
    }

    pub fn note(&self, quiet: bool) -> String {
        if quiet
            && self.done == 0
            && self.retrying == 0
            && self.failed == 0
            && self.lost.is_empty()
            && self.error.is_none()
        {
            return String::new();
        }
        let mut note = String::new();
        if self.done > 0 {
            note.push_str(&format!(
                "Re-encrypted {} under new keys.\n",
                count(self.done, "attachment")
            ));
        }
        if self.waiting > 0 {
            note.push_str(&format!(
                "{} not complete on the server yet; `obsidian sync` re-encrypts {} once complete.\n",
                count(self.waiting, "attachment"),
                if self.waiting == 1 { "it" } else { "them" }
            ));
        }
        if self.retrying > 0 {
            note.push_str(&format!(
                "{} could not be re-encrypted this time; `obsidian sync` tries again, up to {MAX_RESEAL_ATTEMPTS} times.\n",
                count(self.retrying, "attachment"),
            ));
        }
        if self.failed > 0 {
            note.push_str(&format!(
                "{} could not be re-encrypted after {MAX_RESEAL_ATTEMPTS} tries and still open with the old key; detach those files and attach them again to replace it.\n",
                count(self.failed, "attachment"),
            ));
        }
        for name in &self.lost {
            note.push_str(&format!(
                "The re-encrypted copy of {name} is missing on the server and the old copy is no longer on the item; attach the file again.\n"
            ));
        }
        if let Some(error) = &self.error {
            note.push_str(&format!(
                "Re-encrypting attachments stopped ({error}); run `obsidian sync` to try again.\n"
            ));
        }
        note
    }
}

fn settle(
    client: &mut Client,
    store: &mut VaultStore,
    http: &Http,
    (vault, item, old, new): (VaultId, ItemId, AttachmentId, AttachmentId),
) -> Result<bool, CliError> {
    if !complete_blobs(client, store, http)?.contains(&new) {
        return Ok(false);
    }
    store.switch_reseal(vault, item, old)?;
    Session::new(http).sync(client, store)?;
    retire(client, store, http, old)?;
    Ok(true)
}

fn copy_one(
    client: &Client,
    store: &mut VaultStore,
    http: &Http,
    (vault, item, old): (VaultId, ItemId, &Attachment),
    uploaded: &mut u64,
) -> Result<AttachmentId, CliError> {
    let new = old.rekeyed(reserve(client, store, http, old.sealed_len())?)?;
    let copied = copy_resealed(client, store, http, old, &new, uploaded)
        .and_then(|()| Ok(store.reseal_attachment(vault, item, old.id(), new.clone())?));
    if copied.is_err() {
        discard(client, store, http, new.id());
    }
    copied.map(|()| new.id())
}

fn reseal(
    client: &mut Client,
    store: &mut VaultStore,
    http: &Http,
    outcome: &mut Resealed,
) -> Result<(), CliError> {
    let Some(plan) = store.reseal_plan()? else {
        return Ok(());
    };
    for old in &plan.stale {
        store.retire_reseal(*old)?;
    }
    let complete = complete_blobs(client, store, http)?;
    let mut kept = Vec::new();
    for swap in &plan.swapped {
        if complete.contains(&swap.new) {
            kept.push((swap.vault, swap.item, swap.old, swap.new));
        } else if swap.holds_old {
            store.abandon_reseal(swap.vault, swap.item, swap.old)?;
        } else {
            let name = store
                .item(swap.vault, swap.item)?
                .attachment(swap.new)
                .map_or_else(|| super::hex(swap.new.0), |copy| copy.name().to_owned());
            retire(client, store, http, swap.old)?;
            outcome.lost.push(name);
        }
    }
    if !plan.swapped.is_empty() {
        Session::new(http).sync(client, store)?;
    }
    for swap in kept {
        if settle(client, store, http, swap)? {
            outcome.done += 1;
        }
    }
    let mut uploaded = 0;
    let mut swaps = 0;
    for (vault, item, old) in &plan.due {
        if !complete.contains(&old.id()) {
            outcome.waiting += 1;
            continue;
        }
        let new = match copy_one(client, store, http, (*vault, *item, old), &mut uploaded) {
            Ok(new) => new,
            Err(CliError::Damaged(_)) => {
                if !store.reseal_failed(old.id())? {
                    outcome.retrying += 1;
                }
                continue;
            }
            Err(error) => return Err(error),
        };
        swaps += 1;
        sync_swap(client, store, http, swaps)?;
        if settle(client, store, http, (*vault, *item, old.id(), new))? {
            outcome.done += 1;
        } else {
            outcome.retrying += 1;
        }
    }
    match store.finish_reseal() {
        Ok(()) | Err(obsidian_vault::VaultError::Stale) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub fn reseal_with(client: &mut Client, store: &mut VaultStore, http: &Http) -> Resealed {
    let mut outcome = Resealed::default();
    if let Err(error) = reseal(client, store, http, &mut outcome) {
        outcome.error = Some(error.to_string());
    }
    outcome.failed = store
        .reseal_plan()
        .ok()
        .flatten()
        .map_or(0, |plan| plan.failed);
    outcome
}

pub fn reseal_linked(store: &mut VaultStore) -> Resealed {
    match linked(store) {
        Ok((mut client, http)) => reseal_with(&mut client, store, &http),
        Err(error) => Resealed::stopped(&error),
    }
}
