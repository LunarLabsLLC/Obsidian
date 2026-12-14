use obsidian_cli::error::CliError;
use obsidian_cli::net::attachment::with_share_copies;
use obsidian_cli::net::http::refusal;
use obsidian_cli::net::share::{PreparedLink, prepare};
use obsidian_sync::Client;
use obsidian_sync::link::{
    LinkCreateRequest, LinkEnd, LinkList, LinkSummary, create_request, list_request, revoke_request,
};
use obsidian_sync::session::{HttpRequest, Transport, stamp};
use obsidian_vault::{
    Attachment, LeftOut, ShareContent, ShareId, VaultStore, is_shareable, shared_copy,
};
use serde::{Deserialize, Serialize, Serializer};
use zeroize::Zeroizing;

use super::{Live, Open, Session, hex};
use crate::error::{AppError, AppResult};
use crate::sync::server::{LiveTransport, expect_ok, linked};

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ShareSource {
    Item {
        handle: u32,
        with_one_time_code: bool,
        without_files: bool,
    },
    Text {
        title: Option<String>,
        text: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareSettings {
    lifetime_secs: u64,
    view_limit: Option<u64>,
    passcode: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum Omitted {
    OneTimeCode,
    CardPin,
    Other,
    Attachments,
}

impl From<LeftOut> for Omitted {
    fn from(value: LeftOut) -> Self {
        match value {
            LeftOut::OneTimeCode => Self::OneTimeCode,
            LeftOut::CardPin => Self::CardPin,
            LeftOut::Other => Self::Other,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareMetadata {
    id: String,
    size: u64,
    passcode: bool,
    created: u64,
    expires: u64,
    views: u64,
    view_limit: Option<u64>,
    last_view: Option<u64>,
    ended: Option<LinkEnd>,
    ended_at: Option<u64>,
}

impl From<LinkSummary> for ShareMetadata {
    fn from(link: LinkSummary) -> Self {
        Self {
            id: hex(link.id.0),
            size: link.size,
            passcode: link.passcode,
            created: link.created,
            expires: link.expires,
            views: link.views,
            view_limit: link.view_limit,
            last_view: link.last_view,
            ended: link.ended.map(|(end, _)| end),
            ended_at: link.ended.map(|(_, at)| at),
        }
    }
}

pub struct ShareCreated {
    link: ShareMetadata,
    url: Zeroizing<String>,
    passcode: Option<Zeroizing<String>>,
    left_out: Vec<Omitted>,
}

impl Serialize for ShareCreated {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Reply<'a> {
            link: &'a ShareMetadata,
            url: &'a str,
            passcode: Option<&'a str>,
            left_out: &'a [Omitted],
        }

        Reply {
            link: &self.link,
            url: &self.url,
            passcode: self.passcode.as_deref().map(String::as_str),
            left_out: &self.left_out,
        }
        .serialize(serializer)
    }
}

fn share_content(
    open: &Open,
    source: ShareSource,
) -> AppResult<(ShareContent, Vec<Omitted>, &[Attachment])> {
    match source {
        ShareSource::Text { title, text } => Ok((
            ShareContent::text(title.as_deref(), &Zeroizing::new(text))?,
            Vec::new(),
            &[],
        )),
        ShareSource::Item {
            handle,
            with_one_time_code,
            without_files,
        } => {
            let (vault, id) = open.resolve(handle)?;
            let record = open.store.item(vault, id)?;
            if record.trashed().is_some() {
                return Err(AppError::Invalid(
                    "restore the item from the trash before sharing it".to_owned(),
                ));
            }
            if !is_shareable(record.item().kind()) {
                return Err(AppError::Invalid(
                    "this item type cannot be shared with a link".to_owned(),
                ));
            }
            let (copy, left_out) = shared_copy(record.item(), with_one_time_code)?;
            let mut left_out: Vec<_> = left_out.into_iter().map(Omitted::from).collect();
            let attachments: &[Attachment] = if without_files {
                if !record.attachments().is_empty() {
                    left_out.push(Omitted::Attachments);
                }
                &[]
            } else {
                record.attachments()
            };
            Ok((ShareContent::item(copy, Vec::new())?, left_out, attachments))
        }
    }
}

fn share_id(id: &str) -> AppResult<ShareId> {
    data_encoding::HEXLOWER
        .decode(id.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(ShareId)
        .ok_or_else(|| AppError::Invalid("use the full share ID".to_owned()))
}

impl Session {
    pub fn share_create(
        &self,
        source: ShareSource,
        settings: ShareSettings,
    ) -> AppResult<ShareCreated> {
        self.with(|open| {
            let (client, http) = linked(&open.store)?;
            let (content, left_out, attachments) = share_content(open, source)?;
            let live = self.live(open);
            let mut transport = LiveTransport::new(&http, live);
            with_share_copies(
                &client,
                &open.store,
                &mut |request| {
                    let response = transport.send(HttpRequest::from_client(request))?;
                    if (200..300).contains(&response.status) {
                        Ok(response.body)
                    } else {
                        Err(refusal(&response))
                    }
                },
                attachments,
                || Ok(()),
                |files, ids| {
                    live.check()?;
                    let content = match content {
                        ShareContent::Item { item, .. } => ShareContent::item(item, files)?,
                        text => text,
                    };
                    let PreparedLink {
                        link,
                        passcode,
                        request,
                    } = prepare(
                        &content,
                        settings.lifetime_secs,
                        settings.view_limit,
                        settings.passcode,
                        ids,
                    )?;
                    let created = publish(&client, &open.store, &request, &http, live)?;
                    Ok(ShareCreated {
                        link: created.into(),
                        url: link.url(&http.server),
                        passcode,
                        left_out,
                    })
                },
            )
        })
    }

    pub fn share_list(&self) -> AppResult<Vec<ShareMetadata>> {
        self.with(|open| {
            let (client, http) = linked(&open.store)?;
            let request = list_request(&client, &open.store, stamp().map_err(CliError::from)?)
                .map_err(CliError::from)?;
            let body = exchange(&mut LiveTransport::new(&http, self.live(open)), &request)?;
            let listed = LinkList::from_cbor(&body).map_err(CliError::from)?;
            Ok(listed.links.into_iter().map(ShareMetadata::from).collect())
        })
    }

    pub fn share_revoke(&self, id: &str) -> AppResult<()> {
        self.with(|open| {
            let id = share_id(id)?;
            let (client, http) = linked(&open.store)?;
            withdraw(
                &client,
                &open.store,
                id,
                &mut LiveTransport::new(&http, self.live(open)),
            )
        })
    }
}

fn publish(
    client: &Client,
    store: &VaultStore,
    request: &LinkCreateRequest,
    transport: impl Transport,
    live: Live<'_>,
) -> AppResult<LinkSummary> {
    let mut transport = LiveTransport::new(transport, live);
    let mut send = || {
        live.check()?;
        let signed = create_request(client, store, request, stamp().map_err(CliError::from)?)
            .map_err(CliError::from)?;
        exchange(&mut transport, &signed)
    };
    let response = match send() {
        Err(AppError::Unreachable(_)) => send(),
        response => response,
    };
    if matches!(response, Err(AppError::Unreachable(_))) && live.holds() {
        let _ = withdraw(client, store, request.id, &mut transport);
    }
    let created = LinkSummary::from_cbor(&response?).map_err(CliError::from)?;
    if created.id != request.id {
        return Err(AppError::Failed(
            "the server returned a different share ID".to_owned(),
        ));
    }
    Ok(created)
}

fn withdraw(
    client: &Client,
    store: &VaultStore,
    id: ShareId,
    transport: &mut impl Transport,
) -> AppResult<()> {
    let signed = revoke_request(client, store, id, stamp().map_err(CliError::from)?)
        .map_err(CliError::from)?;
    exchange(transport, &signed).map(drop)
}

fn exchange(
    transport: &mut impl Transport,
    request: &obsidian_sync::ClientRequest,
) -> AppResult<Vec<u8>> {
    expect_ok(
        transport
            .send(HttpRequest::from_client(request))
            .map_err(CliError::from)?,
    )
}

#[cfg(test)]
mod tests {
    use obsidian_crypto::{SigningKey, SymmetricKey};
    use obsidian_model::{Item, ItemKind};
    use obsidian_sync::session::{HttpResponse, PROOF_HEADER, SessionError};
    use obsidian_sync::{AccountCreateResponse, HttpMethod, ServerReceipt};
    use obsidian_vault::{AttachmentId, RecordEdit};

    use super::*;
    use crate::vault::testing::{PASSWORD, Scratch};

    #[test]
    #[ignore = "requires OBSIDIAN_TEST_SERVER_BIN and OBSIDIAN_TEST_CLI_BIN"]
    fn desktop_passcoded_item_round_trip() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        use obsidian_sync::attachment::{AttachmentStatus, create_request, upload_part_request};
        use serde_json::{Value, json};

        use crate::sync::server::tests::server_with;
        use crate::vault::items::tests::add_login;

        let server = server_with(&[]).expect("set OBSIDIAN_TEST_SERVER_BIN");
        let cli = std::env::var_os("OBSIDIAN_TEST_CLI_BIN").expect("set OBSIDIAN_TEST_CLI_BIN");
        let sender = Scratch::new("share-sender");
        let recipient = Scratch::new("share-recipient");
        std::fs::create_dir(&recipient.session.dir).unwrap();
        let out = recipient.session.dir.join("received");
        let session = &sender.session;
        session
            .create_account(PASSWORD, Some(&server.url), Some("sender@example.test"))
            .unwrap();
        session.confirm_kit(false).unwrap();

        let title = "Example Travel";
        let handle = add_login(session, title);
        let bytes = b"synthetic attachment\x00\xff";
        let file = session
            .with(|open| {
                let (client, http) = linked(&open.store)?;
                let (vault, item) = open.resolve(handle)?;
                let request = create_request(
                    &client,
                    &open.store,
                    obsidian_vault::sealed_len(bytes.len() as u64),
                    stamp().unwrap(),
                )
                .unwrap();
                let reserved = exchange(&mut &http, &request)?;
                let id = AttachmentStatus::from_cbor(&reserved).unwrap().id;
                let file = Attachment::new(
                    id,
                    "report.bin",
                    bytes.len() as u64,
                    obsidian_crypto::sha256(bytes),
                    1,
                )?;
                open.store
                    .edit_item(vault, item, RecordEdit::Attach(file.clone()))?;
                Ok(file)
            })
            .unwrap();
        session.sync_now().unwrap().unwrap();
        session
            .with(|open| {
                let (client, http) = linked(&open.store)?;
                let sealed = file.seal_chunk(0, bytes)?;
                let request = upload_part_request(
                    &client,
                    &open.store,
                    file.id(),
                    0,
                    &sealed,
                    stamp().unwrap(),
                )
                .unwrap();
                exchange(&mut &http, &request)?;
                Ok(())
            })
            .unwrap();

        assert!(session.share_list().unwrap().is_empty());
        let created = session
            .share_create(
                ShareSource::Item {
                    handle,
                    with_one_time_code: false,
                    without_files: false,
                },
                ShareSettings {
                    lifetime_secs: 3600,
                    view_limit: Some(2),
                    passcode: true,
                },
            )
            .unwrap();
        let link = &created.link;
        let passcode = created.passcode.as_ref().unwrap();
        let (origin, parsed) = obsidian_vault::ShareLink::parse(&created.url).unwrap();
        assert_eq!(origin, server.url);
        assert_eq!(hex(parsed.id().0), link.id);
        assert_eq!(
            serde_json::to_value(&created.left_out).unwrap(),
            json!(["one-time-code"])
        );
        assert!(link.passcode);
        assert_eq!(link.expires - link.created, 3600);
        assert_eq!(link.view_limit, Some(2));
        assert_eq!(link.views, 0);
        assert_eq!(link.ended, None);
        let metadata = serde_json::to_value(link).unwrap();
        assert_eq!(
            serde_json::to_value(session.share_list().unwrap()).unwrap(),
            json!([metadata])
        );

        let open = || {
            let mut child = Command::new(&cli)
                .args(["--json", "share", "open", "--out"])
                .arg(&out)
                .env_clear()
                .env("HOME", &recipient.session.dir)
                .env("XDG_RUNTIME_DIR", &recipient.session.dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            write!(
                child.stdin.take().unwrap(),
                "{}\n{}\n",
                *created.url,
                **passcode
            )
            .unwrap();
            child.wait_with_output().unwrap()
        };
        let opened = open();
        assert!(
            opened.status.success(),
            "{}",
            String::from_utf8_lossy(&opened.stderr)
        );
        let opened: Value = serde_json::from_slice(&opened.stdout).unwrap();
        assert_eq!(opened["title"], title);
        assert_eq!(opened["type"], "login");
        assert_eq!(
            opened["fields"],
            json!([
                {"name": "username", "type": "text", "value": "mara.demo@example.com"},
                {"name": "password", "type": "hidden", "value": "meadow-quartz-otter-ember-41"},
                {"name": "url", "type": "url", "value": "https://travel.example.com/sign-in"}
            ])
        );
        let [shared_file] = opened["files"].as_array().unwrap().as_slice() else {
            panic!("expected one shared attachment");
        };
        let file_id = shared_file["id"].as_str().unwrap();
        assert_ne!(file_id, hex(file.id().0));
        assert_eq!(shared_file["name"], "report.bin");
        assert_eq!(shared_file["size"], bytes.len());
        let received = out.join("report.bin");
        assert_eq!(opened["saved"], json!([{"id": file_id, "path": received}]));
        assert_eq!(std::fs::read(&received).unwrap(), bytes);

        let mut listed = session.share_list().unwrap();
        assert_eq!(listed.len(), 1);
        let viewed = listed.pop().unwrap();
        assert_eq!(viewed.id, link.id);
        assert_eq!(viewed.views, 1);
        assert_eq!(viewed.view_limit, Some(2));
        assert!(viewed.last_view.is_some());
        assert_eq!(viewed.ended, None);

        session.share_revoke(&link.id).unwrap();
        let mut listed = session.share_list().unwrap();
        assert_eq!(listed.len(), 1);
        let revoked = listed.pop().unwrap();
        assert_eq!(revoked.id, link.id);
        assert_eq!(revoked.views, 1);
        assert_eq!(revoked.ended, Some(LinkEnd::Revoked));
        assert!(revoked.ended_at.is_some());
        let refused = open();
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stdout).contains("the sender revoked this link"));
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
    }

    const SERVER: &str = "https://example.test";

    fn linked_client(store: &mut VaultStore) -> Client {
        let key = SigningKey::from_seed(SymmetricKey::from_bytes([7; 32]));
        let mut client = Client::turn_on_sync(store, SERVER, key.verifying_key()).unwrap();
        let stamp = stamp().unwrap();
        let request = client.register(None, stamp).unwrap();
        let state = client.state();
        let receipt = ServerReceipt::sign(
            &key,
            SERVER,
            state.account(),
            state.device(),
            stamp.jti,
            100_000,
            state.registry_head(),
            Vec::new(),
        )
        .unwrap();
        let response = AccountCreateResponse {
            receipt: receipt.to_cbor(),
        };
        client
            .accept_registration(store, &request, &response.to_cbor().unwrap())
            .unwrap();
        client
    }

    struct CreateServer<'a> {
        requests: &'a mut Vec<HttpRequest>,
        summary: LinkSummary,
        lock: Option<&'a Session>,
    }

    impl Transport for CreateServer<'_> {
        fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
            self.requests.push(request);
            if let Some(session) = self.lock {
                assert!(session.lock());
            } else if self.requests.len() == 1 {
                return Err(SessionError::Unreachable);
            }
            Ok(HttpResponse {
                status: 200,
                body: self.summary.to_cbor(),
            })
        }
    }

    #[test]
    fn share_create_retries_the_same_wire_body_with_a_fresh_proof_then_discards_a_late_reply() {
        let scratch = Scratch::new("share-lifecycle");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        let prepared = prepare(
            &ShareContent::text(None, "Synthetic share text").unwrap(),
            3600,
            Some(1),
            false,
            Vec::new(),
        )
        .unwrap();
        let id = prepared.request.id;
        let summary = LinkSummary {
            id,
            size: 1024,
            passcode: false,
            created: 100,
            expires: 3700,
            views: 0,
            view_limit: Some(1),
            last_view: None,
            ended: None,
        };
        let client = session
            .with(|open| Ok(linked_client(&mut open.store)))
            .unwrap();
        let mut requests = Vec::new();
        let created = session
            .with(|open| {
                let transport = CreateServer {
                    requests: &mut requests,
                    summary: summary.clone(),
                    lock: None,
                };
                publish(
                    &client,
                    &open.store,
                    &prepared.request,
                    transport,
                    session.live(open),
                )
            })
            .unwrap();
        assert_eq!(created, summary);
        let metadata = serde_json::to_value(ShareMetadata::from(created)).unwrap();
        let listed_id = metadata["id"].as_str().unwrap();
        assert_eq!(share_id(listed_id).unwrap(), id);
        assert!(share_id(&listed_id[..8]).is_err());
        assert_eq!(metadata["passcode"], false);
        assert!(metadata.get("url").is_none());
        assert!(metadata.get("text").is_none());

        let [first, retried] = requests.as_slice() else {
            panic!("expected one retry");
        };
        assert_eq!(first.method, HttpMethod::Post);
        assert_eq!(first.url, format!("{SERVER}/v1/links"));
        assert_eq!(first.body, retried.body);
        assert_eq!(LinkCreateRequest::from_cbor(&first.body).unwrap().id, id);
        let proof = |request: &HttpRequest| {
            let (_, value) = request
                .headers
                .iter()
                .find(|(name, _)| *name == PROOF_HEADER)
                .unwrap();
            obsidian_sync::RequestProof::from_header(value).unwrap()
        };
        assert_ne!(proof(first).jti(), proof(retried).jti());

        requests.clear();
        let result = session.with(|open| {
            let transport = CreateServer {
                requests: &mut requests,
                summary,
                lock: Some(session),
            };
            publish(
                &client,
                &open.store,
                &prepared.request,
                transport,
                session.live(open),
            )
        });
        assert_eq!(result, Err(AppError::Locked));
        assert_eq!(requests.len(), 1);
        assert!(matches!(session.share_list(), Err(AppError::Locked)));
        assert!(matches!(
            session.share_revoke(&hex(id.0)),
            Err(AppError::Locked)
        ));
    }

    #[test]
    fn share_copy_failure_discards_the_reserved_blob() {
        use obsidian_sync::attachment::AttachmentStatus;

        let scratch = Scratch::new("share-copy-cleanup");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        session
            .with(|open| {
                let client = linked_client(&mut open.store);
                let source = Attachment::new(AttachmentId([1; 16]), "sample.pdf", 4, [2; 32], 9)?;
                let reserved = AttachmentId([3; 16]);
                let mut methods = Vec::new();
                let result: Result<(), CliError> = with_share_copies(
                    &client,
                    &open.store,
                    &mut |request| {
                        methods.push(request.method());
                        match request.method() {
                            HttpMethod::Post => Ok(AttachmentStatus {
                                id: reserved,
                                size: source.sealed_len(),
                                received: Vec::new(),
                            }
                            .to_cbor()?),
                            HttpMethod::Get => {
                                Err(CliError::Damaged("synthetic failure".to_owned()))
                            }
                            HttpMethod::Delete => {
                                assert!(request.url().ends_with(&hex(reserved.0)));
                                Ok(Vec::new())
                            }
                            _ => panic!("unexpected attachment request"),
                        }
                    },
                    std::slice::from_ref(&source),
                    || panic!("unexpected attachment upload"),
                    |_, _| panic!("unexpected share publication"),
                );
                assert!(matches!(result, Err(CliError::Damaged(_))));
                assert_eq!(
                    methods,
                    [HttpMethod::Post, HttpMethod::Get, HttpMethod::Delete]
                );
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn share_item_includes_attachments_unless_explicitly_omitted() {
        let scratch = Scratch::new("share-files");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        session
            .with(|open| {
                let vault = open.store.personal_vault();
                let item = Item::new(ItemKind::Document, "Synthetic document").unwrap();
                let id = open.store.add_item(vault, item)?;
                let attachment =
                    Attachment::new(AttachmentId([1; 16]), "sample.pdf", 4, [2; 32], 9)?;
                open.store
                    .edit_item(vault, id, RecordEdit::Attach(attachment))?;
                let handle = open.handle(vault, id);
                let source = |without_files| ShareSource::Item {
                    handle,
                    with_one_time_code: false,
                    without_files,
                };
                let (_, left_out, included) = share_content(open, source(false))?;
                assert_eq!(included.len(), 1);
                assert_eq!(included[0].id(), AttachmentId([1; 16]));
                assert!(left_out.is_empty());
                let (content, left_out, included) = share_content(open, source(true))?;
                assert!(included.is_empty());
                assert!(matches!(content, ShareContent::Item { files, .. } if files.is_empty()));
                assert!(matches!(left_out.as_slice(), [Omitted::Attachments]));
                Ok(())
            })
            .unwrap();
    }
}
