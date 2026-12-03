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
    Attachment, AttachmentId, CHUNK_LEN, ItemId, MAX_ATTACHMENT_LEN, MAX_ATTACHMENTS, RecordEdit,
    VaultId, VaultStore,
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

fn pick<'a>(
    store: &'a VaultStore,
    vault: VaultId,
    item: ItemId,
    wanted: &str,
) -> Result<&'a Attachment, CliError> {
    let wanted_lower = wanted.to_lowercase();
    let record = store.item(vault, item)?;
    let by_id: Vec<_> = record
        .attachments()
        .iter()
        .filter(|attachment| wanted.len() >= 4 && hex(attachment.id().0).starts_with(&wanted_lower))
        .collect();
    let found = if by_id.is_empty() {
        record
            .attachments()
            .iter()
            .filter(|attachment| attachment.name() == wanted)
            .collect()
    } else {
        by_id
    };
    match found.as_slice() {
        [one] => Ok(one),
        [] => Err(CliError::NotFound(format!("attachment {wanted}"))),
        _ => Err(CliError::Ambiguous(wanted.to_owned())),
    }
}

fn stop_after(uploaded: u64) -> Result<(), CliError> {
    #[cfg(debug_assertions)]
    if std::env::var("OBSIDIAN_TEST_STOP_AFTER_PARTS").ok() == Some(uploaded.to_string()) {
        return Err(CliError::Invalid("stopped for the test".to_owned()));
    }
    let _ = uploaded;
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
            let sealed = obsidian_vault::sealed_len(size);
            let reserved = AttachmentStatus::from_cbor(&send(
                &http,
                &create_request(&client, store, sealed, stamp()?)?,
            )?)?;
            let attachment = Attachment::new(reserved.id, &name, size, sha256, unix_now())?;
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

fn read_parts(
    client: &Client,
    store: &VaultStore,
    http: &Http,
    attachment: &Attachment,
    mut each: impl FnMut(u64, &[Plaintext]) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let mut hasher = Sha256::new();
    let status = status(client, store, http, attachment.id())?;
    if !status.complete() || status.size != attachment.sealed_len() {
        return Err(CliError::Server(
            "the attachment has not finished uploading; run `obsidian item attach` again on the device that added it".to_owned(),
        ));
    }
    let sealed_chunk = obsidian_vault::SEALED_CHUNK_LEN;
    for part in 0..status.parts() {
        let request = download_part_request(client, store, attachment.id(), part, stamp()?)?;
        let sealed = part_from_cbor(&send(http, &request)?)?;
        let first = part * PART_CHUNKS;
        let expected = (attachment.chunks() - first).min(PART_CHUNKS) as usize * sealed_chunk;
        if sealed.len() != expected {
            return Err(CliError::Server(
                "the server sent a damaged attachment".to_owned(),
            ));
        }
        let opened = (first..)
            .zip(sealed.chunks(sealed_chunk))
            .map(|(index, chunk)| attachment.open_chunk(index, chunk))
            .collect::<Result<Vec<_>, _>>()?;
        for plaintext in &opened {
            hasher.update(plaintext.as_bytes());
        }
        each(part, &opened)?;
    }
    if <[u8; 32]>::from(hasher.finalize()) != *attachment.sha256() {
        return Err(CliError::Server(
            "the server sent a damaged attachment".to_owned(),
        ));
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
    if status(client, store, http, new.id())?.complete() {
        Ok(())
    } else {
        Err(CliError::Server(
            "the server did not keep every re-encrypted part".to_owned(),
        ))
    }
}

fn reseal(
    client: &mut Client,
    store: &mut VaultStore,
    http: &Http,
) -> Result<(usize, usize), CliError> {
    let Some(plan) = store.reseal_plan()? else {
        return Ok((0, 0));
    };
    let listed = AttachmentList::from_cbor(&send(http, &list_request(client, store, stamp()?)?)?)?;
    let ready: BTreeSet<AttachmentId> = listed
        .attachments
        .iter()
        .filter(|summary| summary.complete)
        .map(|summary| summary.id)
        .collect();
    let mut done = 0;
    let mut uploaded = 0;
    for (vault, item, old) in &plan.due {
        if !ready.contains(&old.id()) {
            continue;
        }
        let reserved = AttachmentStatus::from_cbor(&send(
            http,
            &create_request(client, store, old.sealed_len(), stamp()?)?,
        )?)?;
        let new = old.rekeyed(reserved.id)?;
        if let Err(error) = copy_resealed(client, store, http, old, &new, &mut uploaded) {
            let discard = || -> Result<(), CliError> {
                send(http, &delete_request(client, store, new.id(), stamp()?)?).map(drop)
            };
            let _ = discard();
            return Err(error);
        }
        store.replace_attachment(*vault, *item, old.id(), new)?;
        done += 1;
    }
    if done > 0 {
        Session::new(http).sync(client, store)?;
    }
    sweep(client, store, http, |id, _| plan.retired.contains(&id))?;
    let waiting = plan.due.len() - done;
    if waiting == 0 {
        store.finish_reseal()?;
    }
    Ok((done, waiting))
}

pub fn reseal_revoked(
    client: &mut Client,
    store: &mut VaultStore,
    http: &Http,
) -> (usize, bool, String) {
    match reseal(client, store, http) {
        Ok((0, 0)) => (0, false, String::new()),
        Ok((done, 0)) => (
            done,
            false,
            format!(
                "Re-encrypted {} under new keys.\n",
                count(done, "attachment")
            ),
        ),
        Ok((done, waiting)) => (
            done,
            true,
            format!(
                "Re-encrypted {}. {} still uploading; `obsidian sync` re-encrypts the rest once they finish.\n",
                count(done, "attachment"),
                count(waiting, "attachment"),
            ),
        ),
        Err(error) => (
            0,
            true,
            format!(
                "Re-encrypting attachments stopped ({error}); run `obsidian sync` to finish.\n"
            ),
        ),
    }
}
