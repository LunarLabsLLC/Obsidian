use obsidian_crypto::Plaintext;
use obsidian_sync::attachment::{
    AttachmentStatus, PART_CHUNKS, create_request, delete_request, download_part_request,
    part_from_cbor, status_request, upload_part_request,
};
use obsidian_sync::session::stamp;
use obsidian_sync::{Client, ClientRequest};
use obsidian_vault::{
    Attachment, AttachmentId, MAX_ATTACHMENTS, MAX_SHARE_FILES_LEN, VaultError, VaultStore,
};
use sha2::{Digest, Sha256};

use crate::error::CliError;

pub fn status(
    client: &Client,
    store: &VaultStore,
    exchange: &mut impl FnMut(&ClientRequest) -> Result<Vec<u8>, CliError>,
    id: AttachmentId,
) -> Result<AttachmentStatus, CliError> {
    Ok(AttachmentStatus::from_cbor(&exchange(&status_request(
        client,
        store,
        id,
        stamp()?,
    )?)?)?)
}

pub fn reserve(
    client: &Client,
    store: &VaultStore,
    exchange: &mut impl FnMut(&ClientRequest) -> Result<Vec<u8>, CliError>,
    sealed: u64,
) -> Result<AttachmentId, CliError> {
    let reserved = AttachmentStatus::from_cbor(&exchange(&create_request(
        client,
        store,
        sealed,
        stamp()?,
    )?)?)?;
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

pub fn open_part(
    attachment: &Attachment,
    part: u64,
    sealed: &[u8],
) -> Result<Vec<Plaintext>, CliError> {
    obsidian_sync::attachment::open_part(attachment, part, sealed).map_err(|_| damaged())
}

pub fn read_parts<F: FnMut(&ClientRequest) -> Result<Vec<u8>, CliError>>(
    client: &Client,
    store: &VaultStore,
    exchange: &mut F,
    attachment: &Attachment,
    mut each: impl FnMut(&mut F, u64, &[Plaintext]) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let mut hasher = Sha256::new();
    let status = status(client, store, exchange, attachment.id())?;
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
        let sealed = part_from_cbor(&exchange(&request)?)?;
        let opened = open_part(attachment, part, &sealed)?;
        for plaintext in &opened {
            hasher.update(plaintext.as_bytes());
        }
        each(exchange, part, &opened)?;
    }
    if <[u8; 32]>::from(hasher.finalize()) != *attachment.sha256() {
        return Err(damaged());
    }
    Ok(())
}

pub fn copy_resealed(
    client: &Client,
    store: &VaultStore,
    exchange: &mut impl FnMut(&ClientRequest) -> Result<Vec<u8>, CliError>,
    old: &Attachment,
    new: &Attachment,
    mut part_uploaded: impl FnMut() -> Result<(), CliError>,
) -> Result<(), CliError> {
    read_parts(client, store, exchange, old, |exchange, part, opened| {
        let mut sealed = Vec::new();
        for (index, plaintext) in (part * PART_CHUNKS..).zip(opened) {
            sealed.extend(new.seal_chunk(index, plaintext.as_bytes())?);
        }
        exchange(&upload_part_request(
            client,
            store,
            new.id(),
            part,
            &sealed,
            stamp()?,
        )?)?;
        part_uploaded()
    })?;
    read_parts(client, store, exchange, new, |_, _, _| Ok(()))
}

pub fn discard(
    client: &Client,
    store: &VaultStore,
    exchange: &mut impl FnMut(&ClientRequest) -> Result<Vec<u8>, CliError>,
    id: AttachmentId,
) {
    let request = stamp()
        .map_err(CliError::from)
        .and_then(|stamp| Ok(delete_request(client, store, id, stamp)?));
    if let Ok(request) = request {
        let _ = exchange(&request);
    }
}

pub fn with_share_copies<T, E: From<CliError>>(
    client: &Client,
    store: &VaultStore,
    exchange: &mut impl FnMut(&ClientRequest) -> Result<Vec<u8>, CliError>,
    attachments: &[Attachment],
    mut part_uploaded: impl FnMut() -> Result<(), CliError>,
    publish: impl FnOnce(Vec<Attachment>, Vec<AttachmentId>) -> Result<T, E>,
) -> Result<T, E> {
    if attachments.len() > MAX_ATTACHMENTS {
        return Err(CliError::from(VaultError::InvalidField).into());
    }
    if attachments.iter().map(Attachment::sealed_len).sum::<u64>() > MAX_SHARE_FILES_LEN {
        return Err(CliError::from(VaultError::TooLarge).into());
    }

    let mut ids = Vec::new();
    let result = (|| {
        let mut copies = Vec::new();
        for old in attachments {
            let id = reserve(client, store, exchange, old.sealed_len())?;
            if ids.contains(&id) {
                return Err(
                    CliError::Server("the server reused a share attachment id".to_owned()).into(),
                );
            }
            ids.push(id);
            let new = old.rekeyed(id).map_err(CliError::from)?;
            copy_resealed(client, store, exchange, old, &new, &mut part_uploaded)?;
            copies.push(new);
        }
        publish(copies, ids.clone())
    })();
    if result.is_err() {
        for id in ids {
            discard(client, store, exchange, id);
        }
    }
    result
}
