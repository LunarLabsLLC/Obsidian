use std::fs::File;
use std::io::{ErrorKind, IsTerminal, Write};
use std::path::Path;

use obsidian_crypto::random_bytes;
use obsidian_generator::{PassphraseOptions, passphrase};
use obsidian_sync::attachment::{part_count, part_from_cbor};
use obsidian_sync::link::{
    LinkCreateRequest, LinkEnd, LinkList, LinkStatus, LinkSummary, LinkViewResponse,
    create_request, file_part_request, list_request, revoke_request, status_request, view_request,
};
use obsidian_sync::session::{HttpRequest, HttpResponse, stamp};
use obsidian_sync::{Client, SyncErrorBody};
use obsidian_vault::{
    Attachment, AttachmentId, LeftOut, ShareContent, ShareId, ShareLink, VaultStore, is_shareable,
    shared_copy,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::attachment::{discard, open_part, share_copies, summaries};
use super::item::field_value;
use super::server::{expect_ok, linked};
use super::{Reply, Secrets, count, date_time, find_item, hex};
use crate::args::{LinkSettings, ShareCommand};
use crate::error::CliError;
use crate::net::http::{Http, refusal};
use crate::paths::create_private;
use crate::secret::prompt;

const PASSCODE_WORDS: usize = 4;

pub fn execute(
    command: &ShareCommand,
    store: &VaultStore,
    secrets: &mut Secrets,
) -> Result<Reply, CliError> {
    match command {
        ShareCommand::Item {
            item,
            settings,
            one_time_code,
            without_files,
        } => share_item(store, item, settings, *one_time_code, *without_files),
        ShareCommand::Text { title, settings } => {
            let text = secrets.pop_front().ok_or(CliError::NoPassword)?;
            let (client, http) = linked(store)?;
            let content = ShareContent::text(title.as_deref(), &text)?;
            publish(&client, store, &http, settings, &content, Vec::new())
        }
        ShareCommand::List => list(store),
        ShareCommand::Revoke { link } => revoke(store, link),
        ShareCommand::Open { .. } => Err(CliError::Invalid(
            "this command does not use the store".to_owned(),
        )),
    }
}

fn share_item(
    store: &VaultStore,
    wanted: &str,
    settings: &LinkSettings,
    one_time_code: bool,
    without_files: bool,
) -> Result<Reply, CliError> {
    let (vault, id) = find_item(store, wanted)?;
    let record = store.item(vault, id)?;
    if record.trashed().is_some() {
        return Err(CliError::Invalid(
            "restore the item from the trash before sharing it".to_owned(),
        ));
    }
    if !is_shareable(record.item().kind()) {
        return Err(CliError::Invalid(format!(
            "an item of type {} cannot be shared with a link",
            record.item().kind().name()
        )));
    }
    let (copy, left_out) = shared_copy(record.item(), one_time_code)?;
    let (client, http) = linked(store)?;
    let files = if without_files {
        Vec::new()
    } else {
        share_copies(&client, store, &http, record.attachments())?
    };
    let ids: Vec<_> = files.iter().map(Attachment::id).collect();
    let published = ShareContent::item(copy, files)
        .map_err(CliError::from)
        .and_then(|content| publish(&client, store, &http, settings, &content, ids.clone()));
    let mut reply = match published {
        Ok(reply) => reply,
        Err(error) => {
            for id in ids {
                discard(&client, store, &http, id);
            }
            return Err(error);
        }
    };
    let mut names = Vec::new();
    for (reason, name, hint) in [
        (
            LeftOut::OneTimeCode,
            "the one-time code",
            " (--one-time-code includes it)",
        ),
        (LeftOut::CardPin, "the card PIN", ""),
        (LeftOut::Other, "fields that links do not carry", ""),
    ] {
        if left_out.contains(&reason) {
            reply.text.push_str(&format!("Left out {name}{hint}\n"));
            names.push(name);
        }
    }
    if without_files && !record.attachments().is_empty() {
        reply.text.push_str("Left out the attachments\n");
        names.push("the attachments");
    }
    reply.json["left_out"] = json!(names);
    Ok(reply)
}

fn publish(
    client: &Client,
    store: &VaultStore,
    http: &Http,
    settings: &LinkSettings,
    content: &ShareContent,
    files: Vec<AttachmentId>,
) -> Result<Reply, CliError> {
    let link = ShareLink::generate()?;
    let passcode = settings
        .passcode
        .then(|| {
            passphrase(&PassphraseOptions {
                words: PASSCODE_WORDS,
                ..PassphraseOptions::default()
            })
        })
        .transpose()?;
    let sealed = link.seal(passcode.as_deref().map(String::as_str), content)?;
    let request = LinkCreateRequest::new(sealed, settings.expires, settings.view_limit(), files)?;
    let send = || {
        let request = create_request(client, store, &request, stamp()?)?;
        expect_ok(http.exchange(HttpRequest::from_client(&request))?)
    };
    let created = match send() {
        Err(CliError::Unreachable(_)) => send(),
        answered => answered,
    };
    let created = match created {
        Ok(created) => LinkSummary::from_cbor(&created)?,
        Err(error) => {
            if matches!(error, CliError::Unreachable(_)) {
                let _ = withdraw(client, store, http, link.id());
            }
            return Err(error);
        }
    };
    let url = link.url(&http.server);
    let mut text = format!(
        "{}\nStops opening on {}, {}\nRevoke it with `obsidian share revoke {}`\n",
        *url,
        date_time(created.expires),
        opens(created.view_limit),
        short(created.id)
    );
    if let Some(passcode) = &passcode {
        text.push_str(&format!(
            "Passcode: {}\nSend the passcode separately from the link. It is not shown again.\n",
            **passcode
        ));
    }
    Ok(Reply::new(
        text,
        json!({
            "link": *url,
            "passcode": passcode.as_deref(),
            "id": hex(created.id.0),
            "expires": created.expires,
            "view_limit": created.view_limit,
        }),
    ))
}

fn opens(limit: Option<u64>) -> String {
    match limit {
        None => "no limit on views".to_owned(),
        Some(1) => "opens once".to_owned(),
        Some(limit) => format!("opens {limit} times at most"),
    }
}

fn short(id: ShareId) -> String {
    hex(id.0)[..8].to_owned()
}

fn own_links(
    client: &Client,
    store: &VaultStore,
    http: &Http,
) -> Result<Vec<LinkSummary>, CliError> {
    let request = list_request(client, store, stamp()?)?;
    let listed = expect_ok(http.exchange(HttpRequest::from_client(&request))?)?;
    Ok(LinkList::from_cbor(&listed)?.links)
}

fn list(store: &VaultStore) -> Result<Reply, CliError> {
    let (client, http) = linked(store)?;
    let links = own_links(&client, store, &http)?;
    let mut text = String::new();
    let mut rows = Vec::new();
    for link in &links {
        let (state, at) = match link.ended {
            None => ("open", link.expires),
            Some((end, at)) => (end_name(end), at),
        };
        let views = match link.view_limit {
            Some(limit) => format!("{} of {limit} views", link.views),
            None => count(usize::try_from(link.views).unwrap_or(usize::MAX), "view"),
        };
        let when = if link.ended.is_none() { "until" } else { "on" };
        text.push_str(&format!(
            "{}  {state} {when} {}  {views}{}  created {}\n",
            short(link.id),
            date_time(at),
            if link.passcode { "  passcode" } else { "" },
            date_time(link.created)
        ));
        rows.push(json!({
            "id": hex(link.id.0),
            "state": state,
            "created": link.created,
            "expires": link.expires,
            "ended": link.ended.map(|(_, at)| at),
            "views": link.views,
            "view_limit": link.view_limit,
            "last_view": link.last_view,
            "passcode": link.passcode,
        }));
    }
    if links.is_empty() {
        text.push_str("No share links\n");
    }
    Ok(Reply::new(text, Value::Array(rows)))
}

const fn end_name(end: LinkEnd) -> &'static str {
    match end {
        LinkEnd::Expired => "expired",
        LinkEnd::Revoked => "revoked",
        LinkEnd::UsedUp => "used up",
    }
}

fn withdraw(client: &Client, store: &VaultStore, http: &Http, id: ShareId) -> Result<(), CliError> {
    let request = revoke_request(client, store, id, stamp()?)?;
    expect_ok(http.exchange(HttpRequest::from_client(&request))?).map(drop)
}

fn revoke(store: &VaultStore, wanted: &str) -> Result<Reply, CliError> {
    let (client, http) = linked(store)?;
    let prefix = wanted.to_lowercase();
    let found: Vec<_> = own_links(&client, store, &http)?
        .into_iter()
        .filter(|link| wanted.len() >= 4 && hex(link.id.0).starts_with(&prefix))
        .collect();
    let link = match found.as_slice() {
        [one] => one,
        [] => return Err(CliError::NotFound(format!("share link {wanted}"))),
        _ => {
            return Err(CliError::Invalid(format!(
                "{wanted} matches more than one link"
            )));
        }
    };
    withdraw(&client, store, &http, link.id)?;
    let opened = match link.views {
        0 => "It was never opened".to_owned(),
        views => format!(
            "It was opened {}; revoking does not take back what was seen",
            if views == 1 {
                "once".to_owned()
            } else {
                format!("{views} times")
            }
        ),
    };
    Ok(Reply::new(
        format!("Revoked {}. {opened}.\n", short(link.id)),
        json!({"id": hex(link.id.0), "views": link.views}),
    ))
}

fn explained(response: HttpResponse) -> Result<Vec<u8>, CliError> {
    if response.status == 200 {
        return Ok(response.body);
    }
    let Ok(body) = SyncErrorBody::from_cbor(&response.body) else {
        return Err(refusal(&response));
    };
    Err(CliError::Invalid(match body.error.as_str() {
        "not-found" => "no link opens here; check that the whole link was copied".to_owned(),
        "wrong-passcode" => {
            "that passcode did not open this link; the link has not been used".to_owned()
        }
        "link-expired" => ended(LinkEnd::Expired),
        "link-revoked" => ended(LinkEnd::Revoked),
        "link-used-up" => ended(LinkEnd::UsedUp),
        "rate-limited" => match body.retry_after {
            Some(secs) => format!(
                "too many passcodes did not match; try again in {}; the link has not been used",
                count(
                    usize::try_from(secs.div_ceil(60)).unwrap_or(usize::MAX),
                    "minute"
                )
            ),
            None => "too many requests; wait a minute and try again".to_owned(),
        },
        _ => return Err(refusal(&response)),
    }))
}

fn ended(end: LinkEnd) -> String {
    match end {
        LinkEnd::Expired => "this link has expired; ask for a new one",
        LinkEnd::Revoked => "the sender revoked this link",
        LinkEnd::UsedUp => {
            "this link was already opened as often as it allows; if that was not you, tell the sender"
        }
    }
    .to_owned()
}

fn fetch(http: &Http, request: &HttpRequest) -> Result<Vec<u8>, CliError> {
    let answered = match http.exchange(request.clone()) {
        Err(CliError::Unreachable(_)) => http.exchange(request.clone()),
        answered => answered,
    };
    explained(answered?)
}

pub fn open(out: Option<&Path>) -> Result<Reply, CliError> {
    let from_stdin = !std::io::stdin().is_terminal();
    let url = prompt::secret("Link: ", from_stdin)?;
    let (server, link) = ShareLink::parse(url.trim()).map_err(|_| {
        CliError::Invalid(
            "this link is not complete; copy all of it, also the part after #".to_owned(),
        )
    })?;
    let http = Http::new(server)?;
    let status = LinkStatus::from_cbor(&fetch(&http, &status_request(&http.server, &link))?)?;
    if let Some(end) = status.ended {
        return Err(CliError::Invalid(ended(end)));
    }
    let passcode = status
        .passcode
        .then(|| prompt::secret("Passcode: ", from_stdin))
        .transpose()?;
    if let Some(out) = out {
        std::fs::create_dir_all(out)?;
    }
    let key = link.unlock(passcode.as_deref().map(String::as_str))?;
    let view = random_bytes()?;
    let request = view_request(&http.server, &link, &key, view);
    let copy = LinkViewResponse::from_cbor(&fetch(&http, &request)?)?;
    let content = key.open(&copy.sealed).map_err(|_| {
        CliError::Damaged("the server sent a copy that this link does not open".to_owned())
    })?;
    match content {
        ShareContent::Text { title, text } => {
            let mut shown = Zeroizing::new(String::new());
            if let Some(title) = &title {
                shown.push_str(&format!("{title}\n"));
            }
            shown.push_str(&printable(&text));
            shown.push('\n');
            let mut reply = Reply::new(String::new(), json!({"title": title, "text": *text}));
            reply.text = shown;
            Ok(reply)
        }
        ShareContent::Item { item, files } => {
            let mut shown = Zeroizing::new(format!(
                "{}\n{:<10}{}\n",
                item.title(),
                "Type",
                item.kind().name()
            ));
            let mut fields = Vec::new();
            for field in item.fields() {
                let value = field_value(field).map(Zeroizing::new).unwrap_or_default();
                shown.push_str(&format!(
                    "{:<10}{}\n",
                    printable(field.name()).as_str(),
                    printable(&value).as_str()
                ));
                fields.push(json!({
                    "name": field.name(),
                    "type": field.kind().name(),
                    "value": *value,
                }));
            }
            let mut saved = Vec::new();
            for file in &files {
                let line = match out.map(|out| save(&http, &link, view, file, out)) {
                    None => format!(
                        "Not saved {} ({} bytes); --out <folder> saves files",
                        file.name(),
                        file.size()
                    ),
                    Some(Ok(path)) => {
                        let line = format!("Saved {}", path.display());
                        saved.push(json!({"id": hex(file.id().0), "path": path}));
                        line
                    }
                    Some(Err(error)) => format!("Not saved {}: {error}", file.name()),
                };
                shown.push_str(&line);
                shown.push('\n');
            }
            let mut reply = Reply::new(
                String::new(),
                json!({
                    "title": item.title(),
                    "type": item.kind().name(),
                    "fields": fields,
                    "files": summaries(&files),
                    "saved": saved,
                }),
            );
            reply.text = shown;
            Ok(reply)
        }
    }
}

fn printable(text: &str) -> Zeroizing<String> {
    let mut shown = Zeroizing::new(String::with_capacity(text.len()));
    for character in text.chars() {
        if character.is_control() && !matches!(character, '\n' | '\t') {
            shown.push(char::REPLACEMENT_CHARACTER);
        } else {
            shown.push(character);
        }
    }
    shown
}

fn file_name(name: &str) -> String {
    let safe = name.replace(
        |character: char| character.is_control() || matches!(character, '/' | '\\'),
        "_",
    );
    if safe.starts_with('.') {
        format!("_{safe}")
    } else {
        safe
    }
}

fn create_new(directory: &Path, name: &str) -> Result<(File, std::path::PathBuf), CliError> {
    let name = file_name(name);
    let mut attempt = 1;
    loop {
        let path = directory.join(match attempt {
            1 => name.clone(),
            _ => format!("{attempt}-{name}"),
        });
        match create_private(&path) {
            Err(CliError::Io(error))
                if error.kind() == ErrorKind::AlreadyExists && attempt < 100 =>
            {
                attempt += 1;
            }
            created => return Ok((created?, path)),
        }
    }
}

fn save(
    http: &Http,
    link: &ShareLink,
    view: [u8; 32],
    file: &Attachment,
    directory: &Path,
) -> Result<std::path::PathBuf, CliError> {
    let (mut out, path) = create_new(directory, file.name())?;
    let mut written = || {
        let mut hasher = Sha256::new();
        for part in 0..part_count(file.sealed_len()) {
            let request = file_part_request(&http.server, link, view, file.id(), part);
            let sealed = part_from_cbor(&fetch(http, &request)?)?;
            for plaintext in open_part(file, part, &sealed)? {
                hasher.update(plaintext.as_bytes());
                out.write_all(plaintext.as_bytes())?;
            }
        }
        if <[u8; 32]>::from(hasher.finalize()) != *file.sha256() {
            return Err(super::attachment::damaged());
        }
        Ok(out.sync_all()?)
    };
    match written() {
        Ok(()) => Ok(path),
        Err(error) => {
            let _ = std::fs::remove_file(&path);
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_file_name_stays_inside_the_chosen_folder() {
        for (name, safe) in [
            ("notes.txt", "notes.txt"),
            ("../../.bashrc", "_.._.._.bashrc"),
            ("/etc/passwd", "_etc_passwd"),
            ("..", "_.."),
            (".profile", "_.profile"),
            ("a\\b", "a_b"),
        ] {
            assert_eq!(file_name(name), safe);
        }
    }

    #[test]
    fn shared_text_cannot_steer_the_terminal() {
        assert_eq!(
            printable("a\u{1b}]0;x\u{7}\r\nb\tc\u{9b}2J").as_str(),
            "a\u{fffd}]0;x\u{fffd}\u{fffd}\nb\tc\u{fffd}2J"
        );
    }
}
