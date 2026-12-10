use super::*;
use obsidian_model::{Field, FieldKind};
use obsidian_server::state::snapshot_reads_per_minute;

fn snapshot_path(device: &Device, page: Option<&str>) -> String {
    let vault = data_encoding::HEXLOWER.encode(&device.vault.0);
    match page {
        Some(token) => format!("/v1/vaults/{vault}/snapshot?page={token}"),
        None => format!("/v1/vaults/{vault}/snapshot"),
    }
}

fn pull(session: &mut Session<Wire<'_>>, device: &Device, page: Option<&str>) -> HttpResponse {
    session
        .send(HttpRequest::from_proof(&signed_get(
            device,
            &snapshot_path(device, page),
        )))
        .unwrap()
}

fn budget(h: &Harness) -> u32 {
    snapshot_reads_per_minute(h.server.config.default_quota_bytes)
}

fn bulky_entries(session: &mut Session<Wire<'_>>, device: &mut Device, count: usize) {
    for index in 0..count {
        let otp = OtpUri::parse(&format!(
            "otpauth://totp/Example:bulk{index}?secret=JBSWY3DPEHPK3PXP&issuer=Example"
        ))
        .unwrap();
        let mut item = otp_item(&otp).unwrap();
        item.set_title(&format!("bulk{index}")).unwrap();
        for part in 0..2 {
            let text = format!("{index:04}{part}").repeat(6_000);
            item.push(Field::text(&format!("notes{part}"), FieldKind::Multiline, &text).unwrap())
                .unwrap();
        }
        device.store.add_item(device.vault, item).unwrap();
        if index % 4 == 3 {
            session.push(&mut device.client, &mut device.store).unwrap();
        }
    }
    session.push(&mut device.client, &mut device.store).unwrap();
}

#[test]
fn repeated_snapshot_pulls_by_one_account_are_limited() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let owner = h.owner();
    let device = first_device(&h, &mut session, &owner);
    for attempt in 0..budget(&h) {
        assert_eq!(pull(&mut session, &device, None).status, 200, "{attempt}");
    }
    let limited = pull(&mut session, &device, None);
    assert_eq!(limited.status, 429);
    assert_eq!(
        SyncErrorBody::from_cbor(&limited.body).unwrap().error,
        SyncErrorCode::RateLimited
    );
}

#[test]
fn a_second_account_keeps_its_own_snapshot_budget() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let first_owner = h.owner();
    let first = first_device(&h, &mut session, &first_owner);
    let second_owner = h.owner();
    let second = first_device(&h, &mut session, &second_owner);
    for _ in 0..=budget(&h) {
        pull(&mut session, &first, None);
    }
    assert_eq!(pull(&mut session, &first, None).status, 429);
    assert_eq!(pull(&mut session, &second, None).status, 200);
}

#[test]
fn a_complete_paged_pull_fits_in_the_budget() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let owner = h.owner();
    let mut device = first_device(&h, &mut session, &owner);
    bulky_entries(&mut session, &mut device, 44);
    let mut pages = 0u32;
    let mut next: Option<String> = None;
    loop {
        let response = pull(&mut session, &device, next.as_deref());
        assert_eq!(response.status, 200, "page {pages}");
        pages += 1;
        next = SnapshotPageResponse::from_cbor(&response.body)
            .unwrap()
            .next_page;
        if next.is_none() {
            break;
        }
    }
    assert!(pages >= 2, "{pages}");
    assert!(pages <= budget(&h), "{pages}");
    let second_pull = pull(&mut session, &device, None);
    assert_eq!(second_pull.status, 200);
}

#[test]
fn unauthenticated_snapshot_requests_do_not_spend_the_budget() {
    let h = Harness::sqlite();
    let mut session = h.session();
    let owner = h.owner();
    let device = first_device(&h, &mut session, &owner);
    let path = snapshot_path(&device, None);
    for _ in 0..=budget(&h) {
        let anonymous = session
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{PUBLIC_URL}{path}"),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap();
        assert_eq!(anonymous.status, 401);
    }
    for _ in 0..=budget(&h) {
        let malformed = pull(&mut session, &device, Some("00"));
        assert_eq!(malformed.status, 400);
    }
    for attempt in 0..budget(&h) {
        assert_eq!(pull(&mut session, &device, None).status, 200, "{attempt}");
    }
}
