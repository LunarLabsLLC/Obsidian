use super::held_requests::signed;
use super::*;
use obsidian_server::audit::export_json_lines;
use obsidian_sync::attachment::{
    self, AttachmentList, AttachmentStatus, part_from_cbor, part_to_cbor,
};
use obsidian_sync::link::{
    self, LinkCreateRequest, LinkEnd, LinkList, LinkStatus, LinkSummary, LinkViewResponse,
    MAX_LINKS_PER_ACCOUNT, MIN_LINK_LIFETIME_SECS, VIEW_HEADER,
};
use obsidian_vault::{
    Attachment, AttachmentId, SEALED_CHUNK_LEN, ShareContent, ShareId, ShareKey, ShareLink,
};
use sqlx::{Column, Row};

const PASSCODE: &str = "violet harbor kettle";
const SECRET: &str = "the shared secret";

fn both(check: impl Fn(&Harness)) {
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

fn text() -> ShareContent {
    ShareContent::text(Some("Spare key"), SECRET).unwrap()
}

fn request(link: &ShareLink, passcode: Option<&str>, views: Option<u64>) -> LinkCreateRequest {
    LinkCreateRequest::new(
        link.seal(passcode, &text()).unwrap(),
        MIN_LINK_LIFETIME_SECS,
        views,
        Vec::new(),
    )
    .unwrap()
}

fn post(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    request: &LinkCreateRequest,
) -> HttpResponse {
    let request = link::create_request(&device.client, &device.store, request, stamp()).unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn shared(
    session: &mut Session<Wire<'_>>,
    device: &Device,
    passcode: Option<&str>,
    views: Option<u64>,
) -> ShareLink {
    let link = ShareLink::generate().unwrap();
    let created = post(session, device, &request(&link, passcode, views));
    assert_eq!(created.status, 201);
    link
}

fn status(session: &mut Session<Wire<'_>>, link: &ShareLink) -> LinkStatus {
    let response = session
        .send(link::status_request(PUBLIC_URL, link))
        .unwrap();
    assert_eq!(response.status, 200);
    LinkStatus::from_cbor(&response.body).unwrap()
}

fn open(
    session: &mut Session<Wire<'_>>,
    link: &ShareLink,
    key: &ShareKey,
    view: [u8; 32],
) -> HttpResponse {
    session
        .send(link::view_request(PUBLIC_URL, link, key, view))
        .unwrap()
}

fn refusal(response: &HttpResponse) -> (u16, String) {
    let body = SyncErrorBody::from_cbor(&response.body).unwrap();
    (response.status, body.error.as_str().to_owned())
}

fn secret(key: &ShareKey, response: &HttpResponse) -> String {
    assert_eq!(response.status, 200);
    let copy = LinkViewResponse::from_cbor(&response.body).unwrap();
    match key.open(&copy.sealed).unwrap() {
        ShareContent::Text { text, .. } => text.to_string(),
        ShareContent::Item { .. } => panic!("expected text"),
    }
}

fn links(session: &mut Session<Wire<'_>>, device: &Device) -> Vec<LinkSummary> {
    let request = link::list_request(&device.client, &device.store, stamp()).unwrap();
    let response = session.send(HttpRequest::from_client(&request)).unwrap();
    assert_eq!(response.status, 200);
    LinkList::from_cbor(&response.body).unwrap().links
}

fn revoke(session: &mut Session<Wire<'_>>, device: &Device, id: ShareId) -> u16 {
    let request = link::revoke_request(&device.client, &device.store, id, stamp()).unwrap();
    session
        .send(HttpRequest::from_client(&request))
        .unwrap()
        .status
}

fn execute(h: &Harness, sql: &'static str) {
    h.rt.block_on(sqlx::query(sql).execute(&h.server.state.db))
        .unwrap();
}

fn device(h: &Harness, session: &mut Session<Wire<'_>>) -> Device {
    let owner = h.owner();
    first_device(h, session, &owner)
}

#[test]
fn a_one_view_link_gives_out_its_copy_once() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let link = ShareLink::generate().unwrap();
        let wanted = request(&link, Some(PASSCODE), Some(1));
        let created = post(&mut session, &device, &wanted);
        assert_eq!(created.status, 201);
        let repeated = post(&mut session, &device, &wanted);
        assert_eq!((repeated.status, &repeated.body), (200, &created.body));
        let other = request(&link, Some(PASSCODE), Some(2));
        assert_eq!(post(&mut session, &device, &other).status, 409);

        for _ in 0..3 {
            let status = status(&mut session, &link);
            assert!(status.passcode && status.ended.is_none());
            assert_eq!((status.views, status.view_limit), (0, Some(1)));
        }
        let wrong = link.unlock(Some("violet harbor kettles")).unwrap();
        let refused = open(&mut session, &link, &wrong, [1; 32]);
        assert_eq!(refusal(&refused), (403, "wrong-passcode".to_owned()));
        let without = link.unlock(None).unwrap();
        let refused = open(&mut session, &link, &without, [1; 32]);
        assert_eq!(refusal(&refused), (403, "wrong-passcode".to_owned()));
        assert_eq!(status(&mut session, &link).views, 0);

        let key = link.unlock(Some(PASSCODE)).unwrap();
        for _ in 0..2 {
            let opened = open(&mut session, &link, &key, [2; 32]);
            assert_eq!(secret(&key, &opened), SECRET);
            assert_eq!(status(&mut session, &link).views, 1);
        }
        let late = open(&mut session, &link, &key, [3; 32]);
        assert_eq!(refusal(&late), (410, "link-used-up".to_owned()));
        assert_eq!(status(&mut session, &link).ended, Some(LinkEnd::UsedUp));
        let listed = links(&mut session, &device);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, link.id());
        assert!(matches!(listed[0].ended, Some((LinkEnd::UsedUp, _))));

        execute(h, "UPDATE share_link_views SET opened_at = opened_at - 900");
        let over = open(&mut session, &link, &key, [2; 32]);
        assert_eq!(refusal(&over), (410, "link-used-up".to_owned()));

        let rows =
            h.rt.block_on(
                sqlx::query("SELECT * FROM audit_log WHERE event LIKE 'share-link.%' ORDER BY seq")
                    .fetch_all(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(rows.len(), 2);
        let sender = device.client.state().device().0.to_vec();
        for (row, (event, actor)) in rows.iter().zip([
            ("share-link.created", Some(sender)),
            ("share-link.viewed", None),
        ]) {
            assert_eq!(
                row.columns().iter().map(Column::name).collect::<Vec<_>>(),
                [
                    "seq",
                    "at",
                    "event",
                    "account_id",
                    "device_id",
                    "prev_hash",
                    "hash",
                    "hash_format"
                ]
            );
            assert_eq!(row.get::<String, _>("event"), event);
            assert_eq!(
                row.get::<Option<Vec<u8>>, _>("account_id"),
                Some(owner.account.id.0.to_vec())
            );
            assert_eq!(row.get::<Option<Vec<u8>>, _>("device_id"), actor);
        }
        let exported =
            h.rt.block_on(export_json_lines(&h.server.state.db, None))
                .unwrap();
        let json = std::str::from_utf8(&exported).unwrap();
        assert!(!json.contains(PASSCODE));
        assert!(!json.contains(SECRET));
        let events: Vec<_> = json
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|row| {
                row["event"]
                    .as_str()
                    .is_some_and(|event| event.starts_with("share-link."))
            })
            .collect();
        assert_eq!(events.len(), rows.len());
        for (row, event) in rows.iter().zip(events) {
            assert_eq!(event.as_object().unwrap().len(), row.columns().len());
            assert_eq!(event["seq"], row.get::<i64, _>("seq"));
            assert_eq!(event["event"], row.get::<String, _>("event"));
            assert_eq!(
                event["account_id"],
                data_encoding::HEXLOWER.encode(&owner.account.id.0)
            );
            assert_eq!(
                event["device_id"],
                serde_json::Value::from(
                    row.get::<Option<Vec<u8>>, _>("device_id")
                        .map(|id| data_encoding::HEXLOWER.encode(&id))
                )
            );
        }
    });
}

#[test]
fn revoking_and_expiry_stop_a_view_that_is_still_running() {
    both(|h| {
        let mut session = h.session();
        let a = device(h, &mut session);
        let b = device(h, &mut session);
        let first = shared(&mut session, &a, None, None);
        let second = shared(&mut session, &a, None, None);
        let (first_key, second_key) = (first.unlock(None).unwrap(), second.unlock(None).unwrap());
        assert_eq!(open(&mut session, &first, &first_key, [1; 32]).status, 200);
        assert_eq!(
            open(&mut session, &second, &second_key, [1; 32]).status,
            200
        );

        assert_eq!(revoke(&mut session, &b, first.id()), 404);
        assert_eq!(links(&mut session, &b), []);
        assert_eq!(revoke(&mut session, &a, first.id()), 204);
        assert_eq!(revoke(&mut session, &a, first.id()), 204);
        for view in [[1; 32], [2; 32]] {
            let refused = open(&mut session, &first, &first_key, view);
            assert_eq!(refusal(&refused), (410, "link-revoked".to_owned()));
        }
        let kept: i64 =
            h.rt.block_on(
                sqlx::query_scalar("SELECT COUNT(*) FROM share_links WHERE sealed IS NOT NULL")
                    .fetch_one(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(kept, 1);

        execute(h, "UPDATE share_links SET expires_at = created_at - 1");
        for view in [[1; 32], [2; 32]] {
            let refused = open(&mut session, &second, &second_key, view);
            assert_eq!(refusal(&refused), (410, "link-expired".to_owned()));
        }
        assert_eq!(status(&mut session, &second).ended, Some(LinkEnd::Expired));
    });
}

type Answer = (u16, Vec<(String, String)>, Vec<u8>);

fn answer(h: &Harness, request: &HttpRequest) -> Answer {
    let http = over_http(request, Body::from(request.body.clone())).unwrap();
    let app = h.server.app.clone();
    h.rt.block_on(async move {
        let response = app.oneshot(http).await.unwrap();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
            .collect();
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body.to_vec())
    })
}

#[test]
fn someone_with_only_the_id_cannot_tell_any_link_apart() {
    both(|h| {
        let mut session = h.session();
        let device = device(h, &mut session);
        let expired = shared(&mut session, &device, None, None);
        execute(h, "UPDATE share_links SET expires_at = created_at - 1");
        let live = shared(&mut session, &device, None, None);
        let locked = shared(&mut session, &device, Some(PASSCODE), Some(5));
        let used_up = shared(&mut session, &device, None, Some(1));
        let key = used_up.unlock(None).unwrap();
        assert_eq!(open(&mut session, &used_up, &key, [1; 32]).status, 200);
        let revoked = shared(&mut session, &device, None, None);
        assert_eq!(revoke(&mut session, &device, revoked.id()), 204);
        let unknown = ShareLink::generate().unwrap();

        let guess = ShareLink::generate().unwrap();
        let guessed_key = guess.unlock(None).unwrap();
        let mut seen = Vec::new();
        for link in [&live, &locked, &expired, &used_up, &revoked, &unknown] {
            let id = data_encoding::HEXLOWER.encode(&link.id().0);
            let guessed_id = data_encoding::HEXLOWER.encode(&guess.id().0);
            for request in [
                link::status_request(PUBLIC_URL, &guess),
                link::view_request(PUBLIC_URL, &guess, &guessed_key, [1; 32]),
                link::file_part_request(PUBLIC_URL, &guess, [1; 32], AttachmentId([1; 16]), 0),
            ] {
                let mut aimed = HttpRequest {
                    url: request.url.replace(&guessed_id, &id),
                    ..request
                };
                assert!(aimed.url.contains(&id));
                seen.push(answer(h, &aimed));
                aimed.headers.retain(|(name, _)| *name != "authorization");
                seen.push(answer(h, &aimed));
            }
        }
        assert_eq!(seen[0].0, 404);
        assert!(seen.iter().all(|answer| *answer == seen[0]), "{seen:?}");
    });
}

#[test]
fn wrong_passcodes_pause_only_their_own_link() {
    both(|h| {
        let mut session = h.session();
        let device = device(h, &mut session);
        let link = shared(&mut session, &device, Some(PASSCODE), Some(1));
        let other = shared(&mut session, &device, Some(PASSCODE), Some(1));
        let key = link.unlock(Some(PASSCODE)).unwrap();
        let wrong = link.unlock(Some("not the passcode")).unwrap();

        let stranger = ShareLink::generate().unwrap();
        let stranger_id = data_encoding::HEXLOWER.encode(&stranger.id().0);
        let id = data_encoding::HEXLOWER.encode(&link.id().0);
        for _ in 0..12 {
            let mut request = link::view_request(PUBLIC_URL, &stranger, &wrong, [1; 32]);
            request.url = request.url.replace(&stranger_id, &id);
            assert_eq!(session.send(request).unwrap().status, 404);
        }
        for _ in 0..10 {
            let refused = open(&mut session, &link, &wrong, [1; 32]);
            assert_eq!(refusal(&refused), (403, "wrong-passcode".to_owned()));
        }
        for key in [&key, &wrong] {
            let paused = open(&mut session, &link, key, [1; 32]);
            assert_eq!(refusal(&paused), (429, "rate-limited".to_owned()));
            let wait = SyncErrorBody::from_cbor(&paused.body).unwrap().retry_after;
            assert!(wait.is_some_and(|secs| (800..=900).contains(&secs)));
        }
        assert_eq!(status(&mut session, &link).views, 0);
        let other_key = other.unlock(Some(PASSCODE)).unwrap();
        let opened = open(&mut session, &other, &other_key, [1; 32]);
        assert_eq!(secret(&other_key, &opened), SECRET);

        execute(
            h,
            "UPDATE rate_windows SET expires_at = 0 WHERE scope = 'link-passcode'",
        );
        let opened = open(&mut session, &link, &key, [1; 32]);
        assert_eq!(secret(&key, &opened), SECRET);
    });
}

fn uploaded(session: &mut Session<Wire<'_>>, device: &Device, bytes: &[u8]) -> Attachment {
    let request = attachment::create_request(
        &device.client,
        &device.store,
        SEALED_CHUNK_LEN as u64,
        stamp(),
    )
    .unwrap();
    let reserved = session.send(HttpRequest::from_client(&request)).unwrap();
    assert_eq!(reserved.status, 201);
    let id = AttachmentStatus::from_cbor(&reserved.body).unwrap().id;
    let file = Attachment::new(
        id,
        "notes.txt",
        bytes.len() as u64,
        obsidian_crypto::sha256(bytes),
        1,
    )
    .unwrap();
    let path = format!(
        "/v1/attachments/{}/parts/0",
        data_encoding::HEXLOWER.encode(&id.0)
    );
    let part = part_to_cbor(&file.seal_chunk(0, bytes).unwrap());
    let stored = session
        .send(signed(device, HttpMethod::Post, &path, part))
        .unwrap();
    assert_eq!(stored.status, 200);
    file
}

fn own_files(session: &mut Session<Wire<'_>>, device: &Device) -> usize {
    let listed = session
        .send(signed(
            device,
            HttpMethod::Get,
            "/v1/attachments",
            Vec::new(),
        ))
        .unwrap();
    AttachmentList::from_cbor(&listed.body)
        .unwrap()
        .attachments
        .len()
}

#[test]
fn files_are_handed_out_only_within_a_running_view() {
    both(|h| {
        let mut session = h.session();
        let device = device(h, &mut session);
        let note =
            obsidian_model::Item::new(obsidian_model::ItemKind::Note, "With a file").unwrap();
        let file = uploaded(&mut session, &device, b"file contents");
        let id = file.id();
        let kept = uploaded(&mut session, &device, b"not shared").id();
        let link = ShareLink::generate().unwrap();
        let content = ShareContent::item(note, vec![file]).unwrap();
        let wanted = LinkCreateRequest::new(
            link.seal(None, &content).unwrap(),
            MIN_LINK_LIFETIME_SECS,
            Some(1),
            vec![id],
        )
        .unwrap();
        assert_eq!(post(&mut session, &device, &wanted).status, 201);
        assert_eq!(own_files(&mut session, &device), 1);

        let mut part = |view, file| {
            session
                .send(link::file_part_request(PUBLIC_URL, &link, view, file, 0))
                .unwrap()
        };
        assert_eq!(part([1; 32], id).status, 404);
        let key = link.unlock(None).unwrap();
        let mut opener = h.session();
        let copy = open(&mut opener, &link, &key, [1; 32]);
        let copy = LinkViewResponse::from_cbor(&copy.body).unwrap();
        let ShareContent::Item { files, .. } = key.open(&copy.sealed).unwrap() else {
            panic!("expected an item");
        };
        let answered = part([1; 32], id);
        assert_eq!(answered.status, 200);
        let sealed = part_from_cbor(&answered.body).unwrap();
        assert_eq!(
            files[0].open_chunk(0, &sealed).unwrap().as_bytes(),
            b"file contents"
        );
        assert_eq!(part([2; 32], id).status, 404);
        assert_eq!(part([1; 32], kept).status, 404);
        let mut without_view = link::file_part_request(PUBLIC_URL, &link, [1; 32], id, 0);
        without_view
            .headers
            .retain(|(name, _)| *name != VIEW_HEADER);
        assert_eq!(opener.send(without_view).unwrap().status, 404);

        assert_eq!(revoke(&mut opener, &device, link.id()), 204);
        assert_eq!(
            refusal(&part([1; 32], id)),
            (410, "link-revoked".to_owned())
        );
        let left: i64 =
            h.rt.block_on(
                sqlx::query_scalar("SELECT COUNT(*) FROM attachments")
                    .fetch_one(&h.server.state.db),
            )
            .unwrap();
        assert_eq!(left, 1);
        assert_eq!(own_files(&mut opener, &device), 1);
    });
}

#[test]
fn an_account_has_a_limit_on_new_and_on_stored_links() {
    both(|h| {
        let mut session = h.session();
        let device = device(h, &mut session);
        let other = self::device(h, &mut session);
        let first = ShareLink::generate().unwrap();
        let wanted = request(&first, None, None);
        assert_eq!(post(&mut session, &device, &wanted).status, 201);
        for _ in 1..obsidian_server::state::LINKS_PER_HOUR {
            shared(&mut session, &device, None, None);
        }
        let one_more = request(&ShareLink::generate().unwrap(), None, None);
        let refused = post(&mut session, &device, &one_more);
        assert_eq!(refusal(&refused), (429, "rate-limited".to_owned()));
        assert_eq!(post(&mut session, &device, &wanted).status, 200);
        shared(&mut session, &other, None, None);

        let account = device.client.state().account().0.to_vec();
        h.rt.block_on(async {
            for _ in obsidian_server::state::LINKS_PER_HOUR as usize..MAX_LINKS_PER_ACCOUNT {
                sqlx::query(
                    "INSERT INTO share_links (id, account_id, request_hash, status_hash, \
                     open_hash, passcode, size, created_at, expires_at, revoked_at) \
                     VALUES ($1, $2, $3, $3, $3, 0, 1, 0, 1, 1)",
                )
                .bind(obsidian_crypto::random_bytes::<16>().unwrap().to_vec())
                .bind(account.clone())
                .bind(vec![0u8; 32])
                .execute(&h.server.state.db)
                .await
                .unwrap();
            }
        });
        execute(
            h,
            "UPDATE rate_windows SET expires_at = 0 WHERE scope = 'link'",
        );
        assert_eq!(links(&mut session, &device).len(), MAX_LINKS_PER_ACCOUNT);
        let refused = post(&mut session, &device, &one_more);
        assert_eq!(refusal(&refused), (413, "quota-exceeded".to_owned()));
    });
}

#[test]
fn one_address_cannot_try_links_without_end() {
    let h = Harness::sqlite();
    let link = ShareLink::generate().unwrap();
    let request = link::status_request(PUBLIC_URL, &link);
    for _ in 0..obsidian_server::state::LINK_REQUESTS_PER_SOURCE_PER_MINUTE {
        assert_eq!(answer(&h, &request).0, 404);
    }
    assert_eq!(answer(&h, &request).0, 429);
    let mut elsewhere = over_http(&request, Body::empty()).unwrap();
    elsewhere
        .headers_mut()
        .insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
    let app = h.server.app.clone();
    let response = h.rt.block_on(app.oneshot(elsewhere)).unwrap();
    assert_eq!(response.status(), 404);
}

#[test]
fn the_database_and_the_log_hold_no_token_and_no_key() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let device = device(&h, &mut session);
    let link = ShareLink::generate().unwrap();
    let key = link.unlock(None).unwrap();
    let path = common::temp_dir().join("log");
    let file = std::fs::File::create(&path).unwrap();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter("trace,sqlx=warn")
            .with_writer(std::sync::Arc::new(file))
            .finish(),
    )
    .unwrap();
    let wanted = request(&link, None, Some(1));
    assert_eq!(post(&mut session, &device, &wanted).status, 201);
    status(&mut session, &link);
    assert_eq!(open(&mut session, &link, &key, [0x5a; 32]).status, 200);
    assert_eq!(open(&mut session, &link, &key, [0x5b; 32]).status, 410);
    assert_eq!(revoke(&mut session, &device, link.id()), 204);
    let log = std::fs::read_to_string(path).unwrap();
    assert!(log.contains("route=/v1/links/{id}/views"), "{log}");
    let url = link.url(PUBLIC_URL);
    let (_, link_key) = url.split_once('#').unwrap();
    for bytes in [
        link.id().0.as_slice(),
        link.status_token().as_slice(),
        key.open_token().as_slice(),
        &[0x5a; 32],
    ] {
        for text in [
            data_encoding::HEXLOWER.encode(bytes),
            data_encoding::BASE64URL_NOPAD.encode(bytes),
        ] {
            assert!(!log.contains(&text), "{log}");
        }
    }
    assert!(!log.contains(link_key));

    let again = shared(&mut session, &device, None, None);
    let again_key = again.unlock(None).unwrap();
    let opened = open(&mut session, &again, &again_key, [0x5a; 32]);
    assert_eq!(opened.status, 200);
    h.rt.block_on(sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&h.server.state.db))
        .unwrap();
    let path = h
        .server
        .config
        .database_url
        .trim_start_matches("sqlite://")
        .split('?')
        .next()
        .unwrap()
        .to_owned();
    let stored = std::fs::read(path).unwrap();
    let holds = |needle: &[u8]| stored.windows(needle.len()).any(|window| window == needle);
    assert!(holds(&again.id().0));
    for absent in [
        again.status_token().as_slice(),
        again_key.open_token().as_slice(),
        &[0x5a; 32],
        SECRET.as_bytes(),
    ] {
        assert!(!holds(absent));
    }
}

#[test]
fn maintenance_preserves_attachments_and_share_view_budget() {
    both(|h| {
        let mut session = h.session();
        let device = device(h, &mut session);
        let file = uploaded(&mut session, &device, b"keep this");
        let path = format!("/v1/attachments/{}", common::hex(&file.id().0));
        let part_path = format!("{path}/parts/0");
        let download = |session: &mut Session<Wire<'_>>| {
            session
                .send(signed(&device, HttpMethod::Get, &part_path, Vec::new()))
                .unwrap()
        };
        let prior = download(&mut session);
        assert_eq!(prior.status, 200);
        let link = shared(&mut session, &device, None, Some(1));
        let key = link.unlock(None).unwrap();
        let audit = || h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
        let before = audit();
        execute(h, "UPDATE instance_maintenance SET enabled = 1");

        for (method, target, body) in [
            (
                HttpMethod::Post,
                "/v1/attachments",
                attachment::AttachmentCreateRequest {
                    size: SEALED_CHUNK_LEN as u64,
                }
                .to_cbor(),
            ),
            (HttpMethod::Post, part_path.as_str(), prior.body.clone()),
            (HttpMethod::Delete, path.as_str(), Vec::new()),
        ] {
            let reply = session.send(signed(&device, method, target, body)).unwrap();
            assert_eq!(refusal(&reply), (503, "maintenance".to_owned()));
        }
        assert_eq!(revoke(&mut session, &device, link.id()), 503);
        assert_eq!(
            refusal(&open(&mut session, &link, &key, [1; 32])),
            (503, "maintenance".to_owned())
        );
        assert_eq!(status(&mut session, &link).views, 0);
        assert_eq!(own_files(&mut session, &device), 1);
        let retained = download(&mut session);
        assert_eq!((retained.status, retained.body), (200, prior.body));
        assert_eq!(audit(), before);

        execute(h, "UPDATE instance_maintenance SET enabled = 0");
        assert_eq!(
            secret(&key, &open(&mut session, &link, &key, [1; 32])),
            SECRET
        );
        assert_eq!(status(&mut session, &link).views, 1);
    });
}
