use axum::http::Method;
use obsidian_account::{AccountId, DeviceKind};
use obsidian_crypto::{RecoveryKey, SigningKey, random_bytes};
use obsidian_ffi::ObsidianError;
use obsidian_keys::{
    DirectoryEntry, EmergencyGrant, EmergencyGrantId, IdentityKeys, IssuerHead,
    MIN_WAITING_PERIOD_SECS, Pin, Role, ServiceAccountGrant, ServiceAccountSpec, ServiceScope,
    ServiceTokenId, VaultKey, VerifiedIdentity,
};
use obsidian_model::VaultId as ModelVaultId;
use obsidian_server::account::deletion::erase_account;
use obsidian_server::account::operator::{block_account, unblock_account};
use obsidian_server::api::wire::{
    CredentialChangeStartRequest, ErrorBody, HOSTED_TICKET_HEADER, HostedSignInRequest,
};
use obsidian_server::audit::verify_chain;
use obsidian_server::auth::hosted::token::{
    HOSTED_IDENTITY_KIND, HOSTED_IDENTITY_LABEL, HOSTED_IDENTITY_VERSION, IdentityBody, key_id,
};
use obsidian_server::store::deletion::DELETION_GRACE_SECS;
use obsidian_sync::auth::{
    AccountDeletionAction, AccountDeletionOperation, AccountDeletionOperationRequest,
    AccountDeletionState, AccountDeletionStatus,
};
use obsidian_sync::cbor::{decode_canonical, encode};
use obsidian_sync::emergency;
use obsidian_sync::link::{self, LinkCreateRequest, MIN_LINK_LIFETIME_SECS};
use obsidian_sync::recovery::RecoveryStartRequest;
use obsidian_sync::service_account;
use obsidian_sync::session::{HttpRequest, HttpResponse, Session, SessionError};
use obsidian_sync::{
    HttpMethod, PairingOffer, PairingScan, RecoveryProof, ServerInfo, SignIn, SignInSetup,
    SyncErrorBody, SyncErrorCode,
};
use obsidian_vault::{ShareContent, ShareLink, Unlock};
use serde_bytes::{ByteArray, ByteBuf};

use super::account_deletion::{
    FfiAccount, Person, deletion_body, ffi_transport, send as send_deletion,
};
use super::common::{
    CLIENT_IP, PUBLIC_URL, config, enrolment_request, finish_log_in, hex, log_in, now_secs,
    postgres_url, proof, sqlite_url, start, start_log_in, start_sign_up, temp_dir,
};
use super::{
    Device, Harness, Wire, add_entry, bearer, credential, first_device, now_ms, signed_proof,
    snapshot, stamp, sync,
};

fn both(check: impl Fn(&Harness)) {
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

fn sync_error_code(response: &HttpResponse) -> SyncErrorCode {
    SyncErrorBody::from_cbor(&response.body).unwrap().error
}

fn api_error_code(body: &[u8]) -> String {
    decode_canonical::<ErrorBody>(body, 1 << 16).unwrap().error
}

fn block(h: &Harness, account: AccountId, reason: &str) {
    h.rt.block_on(block_account(&h.server.state.db, account, reason))
        .unwrap();
}

fn unblock(h: &Harness, account: AccountId) {
    h.rt.block_on(unblock_account(&h.server.state.db, account))
        .unwrap();
}

fn upload_sign_in_identity(h: &Harness, session: &mut Session<Wire<'_>>, device: &mut Device) {
    let setup = SignInSetup::prepare(
        &device.client,
        &device.store,
        Unlock::Account(credential()),
        stamp(),
    )
    .unwrap();
    let appended = session
        .send(HttpRequest::from_client(setup.request()))
        .unwrap();
    assert_eq!(appended.status, 200);
    let upload = setup
        .accept(
            &mut device.client,
            &mut device.store,
            &appended.body,
            stamp(),
        )
        .unwrap();
    let stored = session.send(HttpRequest::from_client(&upload)).unwrap();
    assert_eq!(stored.status, 204);
    let _ = h;
}

fn identity_for(account: AccountId) -> (IdentityKeys, VerifiedIdentity) {
    let keys = IdentityKeys::generate().unwrap();
    let entry = DirectoryEntry::first(account, &keys);
    let (_, verified, _) = Pin::trust_on_first_use(&entry).unwrap();
    (keys, verified)
}

fn blocked_account_enforcement(h: &Harness) {
    let mut session = h.session();
    let mut person = Person::new(h, &mut session);
    let item = add_entry(&mut person.device, "saved-entry", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut person.device).unwrap();
    upload_sign_in_identity(h, &mut session, &mut person.device);

    let share_link = ShareLink::generate().unwrap();
    let share_key = share_link.unlock(None).unwrap();
    let create_req = LinkCreateRequest::new(
        share_link
            .seal(
                None,
                &ShareContent::text(Some("Note"), "secret value").unwrap(),
            )
            .unwrap(),
        MIN_LINK_LIFETIME_SECS,
        Some(5),
        Vec::new(),
    )
    .unwrap();
    let created = session
        .send(HttpRequest::from_client(
            &link::create_request(
                &person.device.client,
                &person.device.store,
                &create_req,
                stamp(),
            )
            .unwrap(),
        ))
        .unwrap();
    assert_eq!(created.status, 201);
    assert_eq!(
        session
            .send(link::status_request(PUBLIC_URL, &share_link))
            .unwrap()
            .status,
        200
    );

    let contact = Person::new(h, &mut session);
    let (owner_keys, owner_verified) = identity_for(person.id());
    let (_, contact_verified) = identity_for(contact.id());
    let grant_id = EmergencyGrantId(random_bytes().unwrap());
    let vault_key = VaultKey::generate(person.device.vault, 1).unwrap();
    let grant = EmergencyGrant::seal(
        grant_id,
        [&vault_key],
        MIN_WAITING_PERIOD_SECS,
        IssuerHead {
            seq: 0,
            hash: [0; 32],
        },
        (&owner_keys, &owner_verified),
        &contact_verified,
    )
    .unwrap();
    let emergency_created = session
        .send(HttpRequest::from_client(
            &emergency::create_grant(&person.device.client, &person.device.store, &grant, stamp())
                .unwrap(),
        ))
        .unwrap();
    assert_eq!(emergency_created.status, 201);

    let service_person = Person::new(h, &mut session);
    let (_, service_verified) = identity_for(service_person.id());
    let token_id = ServiceTokenId::generate().unwrap();
    let scope =
        ServiceScope::from_roles([(ModelVaultId(person.device.vault.0), Role::View)]).unwrap();
    let now = now_secs();
    let spec = ServiceAccountSpec::new(token_id, 1, now, now + 3600, scope).unwrap();
    let service_grant =
        ServiceAccountGrant::issue(&service_verified, spec, (&owner_keys, &owner_verified))
            .unwrap();
    let service_created = session
        .send(HttpRequest::from_client(
            &service_account::create_grant(
                &person.device.client,
                &person.device.store,
                &service_grant,
                stamp(),
            )
            .unwrap(),
        ))
        .unwrap();
    assert_eq!(service_created.status, 201);

    let info = ServerInfo::from_cbor(
        &session
            .send(HttpRequest {
                method: HttpMethod::Get,
                url: format!("{PUBLIC_URL}/v1/info"),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap()
            .body,
    )
    .unwrap();
    let offer = PairingOffer::new(PUBLIC_URL.to_owned(), now_ms(), &info).unwrap();
    let mut scan = PairingScan::new(
        &person.device.client,
        &offer.qr().to_cbor().unwrap(),
        now_ms(),
        &info,
    )
    .unwrap();
    let challenge = scan
        .challenge(&person.device.client, &person.device.store, stamp())
        .unwrap();
    assert_eq!(
        session
            .send(HttpRequest::from_client(&challenge))
            .unwrap()
            .status,
        201
    );
    let challenge_read = offer.challenge_read(now_ms()).unwrap();

    block(h, person.id(), "abuse");

    assert_eq!(
        sync(&mut session, &mut person.device),
        Err(SessionError::Refused {
            status: 403,
            code: Some(SyncErrorCode::AccountBlocked),
        })
    );

    let list_links = session
        .send(HttpRequest::from_client(
            &link::list_request(&person.device.client, &person.device.store, stamp()).unwrap(),
        ))
        .unwrap();
    assert_eq!(list_links.status, 403);
    assert_eq!(sync_error_code(&list_links), SyncErrorCode::AccountBlocked);

    let create_again = ShareLink::generate().unwrap();
    let create_req_2 = LinkCreateRequest::new(
        create_again
            .seal(None, &ShareContent::text(Some("Blocked"), "nope").unwrap())
            .unwrap(),
        MIN_LINK_LIFETIME_SECS,
        Some(1),
        Vec::new(),
    )
    .unwrap();
    let blocked_share = session
        .send(HttpRequest::from_client(
            &link::create_request(
                &person.device.client,
                &person.device.store,
                &create_req_2,
                stamp(),
            )
            .unwrap(),
        ))
        .unwrap();
    assert_eq!(blocked_share.status, 403);
    assert_eq!(
        sync_error_code(&blocked_share),
        SyncErrorCode::AccountBlocked
    );

    let link_status = session
        .send(link::status_request(PUBLIC_URL, &share_link))
        .unwrap();
    assert_eq!(link_status.status, 404);
    assert_eq!(sync_error_code(&link_status), SyncErrorCode::NotFound);
    let link_view = session
        .send(link::view_request(
            PUBLIC_URL,
            &share_link,
            &share_key,
            [1; 32],
        ))
        .unwrap();
    assert_eq!(link_view.status, 404);
    assert_eq!(sync_error_code(&link_view), SyncErrorCode::NotFound);

    let emergency_req = session
        .send(HttpRequest::from_client(
            &emergency::request_access(
                &contact.device.client,
                &contact.device.store,
                grant_id,
                stamp(),
            )
            .unwrap(),
        ))
        .unwrap();
    assert_eq!(emergency_req.status, 403);
    assert_eq!(
        sync_error_code(&emergency_req),
        SyncErrorCode::Other("forbidden".to_owned())
    );

    let service_read = session
        .send(HttpRequest::from_client(
            &service_account::read_grant(
                &service_person.device.client,
                &service_person.device.store,
                token_id,
                stamp(),
            )
            .unwrap(),
        ))
        .unwrap();
    assert_eq!(service_read.status, 403);
    assert_eq!(
        sync_error_code(&service_read),
        SyncErrorCode::Other("forbidden".to_owned())
    );

    let blocked_pairing = session
        .send(bearer(HttpMethod::Get, &challenge_read, Vec::new()))
        .unwrap();
    assert_eq!(blocked_pairing.status, 403);
    assert_eq!(
        sync_error_code(&blocked_pairing),
        SyncErrorCode::AccountBlocked
    );

    let devices_reply = h.rt.block_on(h.server.send(
        Method::GET,
        "/v1/devices",
        CLIENT_IP,
        &[(
            "obsidian-proof",
            proof(
                &person.owner.key,
                person.id(),
                person.owner.device,
                HttpMethod::Get,
                "/v1/devices",
                &[],
                now_secs(),
            ),
        )],
        Vec::new(),
    ));
    assert_eq!(devices_reply.status, 403);
    assert_eq!(api_error_code(&devices_reply.body), "account-blocked");

    let login_session =
        h.rt.block_on(log_in(&h.server, &person.owner.account, "198.51.100.21"));
    let new_device_key = SigningKey::generate().unwrap();
    let enrol_reply = h.rt.block_on(h.server.post(
        "/v1/auth/devices",
        "198.51.100.21",
        &enrolment_request(
            &person.owner.account,
            &login_session,
            &new_device_key,
            DeviceKind::Native,
        ),
    ));
    assert_eq!(enrol_reply.status, 403);
    assert_eq!(api_error_code(&enrol_reply.body), "account-blocked");

    let change_login =
        h.rt.block_on(log_in(&h.server, &person.owner.account, "198.51.100.22"));
    let change_reply = h.rt.block_on(h.server.post(
        "/v1/auth/opaque/change/start",
        "198.51.100.22",
        &CredentialChangeStartRequest {
            login: ByteArray::new(change_login.login),
            request: ByteBuf::from(vec![1u8; 32]),
        },
    ));
    assert_eq!(change_reply.status, 403);
    assert_eq!(api_error_code(&change_reply.body), "account-blocked");

    let (wrong_client, wrong_req) =
        obsidian_account::LoginClient::start(&person.owner.account.secret_key, "wrong password")
            .unwrap();
    let wrong_start = h.rt.block_on(h.server.post(
        "/v1/auth/opaque/login/start",
        "198.51.100.23",
        &obsidian_server::api::wire::LoginStartRequest {
            account: ByteArray::new(person.id().0),
            request: ByteBuf::from(wrong_req),
        },
    ));
    assert_eq!(wrong_start.status, 200);
    let wrong_started: obsidian_server::api::wire::LoginStartResponse = wrong_start.decode();
    assert!(
        wrong_client
            .finish(
                person.id(),
                obsidian_crypto::Argon2Profile::from_name(&wrong_started.profile).unwrap(),
                &wrong_started.response,
            )
            .is_err()
    );
    let wrong_finish = h.rt.block_on(h.server.post(
        "/v1/auth/opaque/login/finish",
        "198.51.100.23",
        &obsidian_server::api::wire::LoginFinishRequest {
            login: wrong_started.login,
            finalization: ByteBuf::from(vec![0u8; 64]),
        },
    ));
    assert_eq!(wrong_finish.status, 401);
    assert_eq!(api_error_code(&wrong_finish.body), "unauthorized");

    let sign_in_started =
        h.rt.block_on(start_log_in(
            &h.server,
            &person.owner.account,
            "198.51.100.24",
            &[],
        ))
        .unwrap();
    let sign_in_finished = h.rt.block_on(h.server.post(
        "/v1/auth/opaque/login/finish",
        "198.51.100.24",
        &sign_in_started.finish,
    ));
    assert_eq!(sign_in_finished.status, 200);
    let sign_in_body: obsidian_server::api::wire::LoginFinishResponse = sign_in_finished.decode();
    let (vault_root_key, _) = person.device.store.account_root_key(credential()).unwrap();
    let sign_in_flow = SignIn::new(
        PUBLIC_URL.to_owned(),
        person.device.client.state().account(),
        vault_root_key,
        sign_in_body.identity.as_deref().unwrap(),
        sign_in_body.recovery.map(|buf| buf.into_vec()),
        now_ms(),
    )
    .unwrap();
    let sign_in_registry = session
        .send(HttpRequest::from_proof(
            &sign_in_flow.registry_request(stamp()).unwrap(),
        ))
        .unwrap();
    assert_eq!(sign_in_registry.status, 403);
    assert_eq!(
        sync_error_code(&sign_in_registry),
        SyncErrorCode::AccountBlocked
    );

    let (entries, _) = snapshot(&person.device);
    assert!(
        entries
            .iter()
            .any(|(id, title)| *id == item && title == "saved-entry")
    );

    let status_reply = send_deletion(&mut session, &person.device, HttpMethod::Get, Vec::new());
    assert_eq!(status_reply.status, 200);
    let deletion_status: AccountDeletionStatus =
        decode_canonical(&status_reply.body, 4096).unwrap();
    assert_eq!(deletion_status.due_at, None);

    let schedule_reply = send_deletion(
        &mut session,
        &person.device,
        HttpMethod::Post,
        deletion_body(h, &person.owner, person.sync_device()),
    );
    assert_eq!(schedule_reply.status, 200);
    let scheduled: AccountDeletionStatus = decode_canonical(&schedule_reply.body, 4096).unwrap();
    assert!(scheduled.due_at.is_some());

    let cancel_reply = send_deletion(&mut session, &person.device, HttpMethod::Delete, Vec::new());
    assert_eq!(cancel_reply.status, 204);

    let op_id: [u8; 16] = random_bytes().unwrap();
    let issue_body = encode(&AccountDeletionOperationRequest {
        id: ByteArray::new(op_id),
        action: AccountDeletionAction::Schedule,
    });
    let issue_proof = signed_proof(
        &person.device,
        HttpMethod::Post,
        "/v1/account/deletion/operations",
        &issue_body,
    );
    let issued = session
        .send(HttpRequest {
            method: HttpMethod::Post,
            url: format!("{PUBLIC_URL}/v1/account/deletion/operations"),
            headers: vec![
                ("content-type", "application/cbor".to_owned()),
                ("obsidian-proof", issue_proof.to_header()),
            ],
            body: issue_body,
        })
        .unwrap();
    assert_eq!(issued.status, 200);
    let op_path = format!("/v1/account/deletion/operations/{}", hex(&op_id));
    let lookup_proof = signed_proof(&person.device, HttpMethod::Get, &op_path, &[]);
    let looked = session
        .send(HttpRequest::from_proof(&lookup_proof))
        .unwrap();
    assert_eq!(looked.status, 200);
    let exec_body = deletion_body(h, &person.owner, person.sync_device());
    let exec_proof = signed_proof(&person.device, HttpMethod::Post, &op_path, &exec_body);
    let executed = session
        .send(HttpRequest {
            method: HttpMethod::Post,
            url: format!("{PUBLIC_URL}{op_path}"),
            headers: vec![
                ("content-type", "application/cbor".to_owned()),
                ("obsidian-proof", exec_proof.to_header()),
            ],
            body: exec_body,
        })
        .unwrap();
    assert_eq!(executed.status, 200);
    let op: AccountDeletionOperation = decode_canonical(&executed.body, 4096).unwrap();
    assert_eq!(op.state, AccountDeletionState::Settled);
    let cancel_again = send_deletion(&mut session, &person.device, HttpMethod::Delete, Vec::new());
    assert_eq!(cancel_again.status, 204);

    unblock(h, person.id());

    sync(&mut session, &mut person.device).unwrap();
    let (entries_after, _) = snapshot(&person.device);
    assert!(entries_after.iter().any(|(id, _)| *id == item));

    assert_eq!(
        session
            .send(link::status_request(PUBLIC_URL, &share_link))
            .unwrap()
            .status,
        200
    );
    let opened = session
        .send(link::view_request(
            PUBLIC_URL,
            &share_link,
            &share_key,
            [2; 32],
        ))
        .unwrap();
    assert_eq!(opened.status, 200);

    let emergency_after = session
        .send(HttpRequest::from_client(
            &emergency::request_access(
                &contact.device.client,
                &contact.device.store,
                grant_id,
                stamp(),
            )
            .unwrap(),
        ))
        .unwrap();
    assert_eq!(emergency_after.status, 204);

    let service_after = session
        .send(HttpRequest::from_client(
            &service_account::read_grant(
                &service_person.device.client,
                &service_person.device.store,
                token_id,
                stamp(),
            )
            .unwrap(),
        ))
        .unwrap();
    assert_eq!(service_after.status, 200);

    let past_request = (now_secs() - MIN_WAITING_PERIOD_SECS - 10) as i64;
    h.rt.block_on(async {
        sqlx::query("UPDATE emergency_grants SET requested_at = $1 WHERE grant_id = $2")
            .bind(past_request)
            .bind(grant_id.0.to_vec())
            .execute(&h.server.state.db)
            .await
            .unwrap();
    });
    block(h, person.id(), "abuse");
    for response in [
        session
            .send(HttpRequest::from_client(
                &emergency::release_grant(
                    &contact.device.client,
                    &contact.device.store,
                    grant_id,
                    stamp(),
                )
                .unwrap(),
            ))
            .unwrap(),
        session
            .send(HttpRequest::from_client(
                &emergency::read_registry(
                    &contact.device.client,
                    &contact.device.store,
                    grant_id,
                    None,
                    stamp(),
                )
                .unwrap(),
            ))
            .unwrap(),
        session
            .send(HttpRequest::from_client(
                &emergency::read_snapshot(
                    &contact.device.client,
                    &contact.device.store,
                    grant_id,
                    person.device.vault,
                    None,
                    stamp(),
                )
                .unwrap(),
            ))
            .unwrap(),
    ] {
        assert_eq!(response.status, 403);
        assert_eq!(
            sync_error_code(&response),
            SyncErrorCode::Other("forbidden".to_owned())
        );
    }
    unblock(h, person.id());
    assert_eq!(
        session
            .send(HttpRequest::from_client(
                &emergency::release_grant(
                    &contact.device.client,
                    &contact.device.store,
                    grant_id,
                    stamp(),
                )
                .unwrap(),
            ))
            .unwrap()
            .status,
        200
    );

    block(h, person.id(), "terms");
    let final_schedule = send_deletion(
        &mut session,
        &person.device,
        HttpMethod::Post,
        deletion_body(h, &person.owner, person.sync_device()),
    );
    assert_eq!(final_schedule.status, 200);
    let final_due: AccountDeletionStatus = decode_canonical(&final_schedule.body, 4096).unwrap();
    let due = final_due.due_at.unwrap();
    let erased =
        h.rt.block_on(erase_account(
            &h.server.state,
            person.id(),
            due + DELETION_GRACE_SECS,
        ))
        .unwrap();
    assert_eq!(erased, obsidian_server::store::deletion::Erased::Deleted);
    assert_eq!(
        sync(&mut session, &mut person.device),
        Err(SessionError::Refused {
            status: 410,
            code: Some(SyncErrorCode::AccountGone),
        })
    );

    h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
}

#[test]
fn blocked_account_enforcement_on_sqlite_and_postgres() {
    both(blocked_account_enforcement);
}

#[test]
fn blocked_account_recovery_claims_are_refused() {
    both(|h| {
        let mut session = h.session();
        let owner = h.owner();
        let device = first_device(h, &mut session, &owner);
        let rec = RecoveryKey::generate().unwrap();
        let sync_account = device.client.state().account().0;
        h.rt.block_on(async {
            sqlx::query(
                "UPDATE sync_accounts SET recovery_id = $1, recovery_key = $2, recovery_seq = 0 WHERE id = $3",
            )
            .bind(rec.recovery_id().as_bytes().to_vec())
            .bind(rec.signing_key().verifying_key().to_bytes().to_vec())
            .bind(sync_account.to_vec())
            .execute(&h.server.state.db)
            .await
            .unwrap();
        });

        block(h, owner.account.id, "security");

        let body = RecoveryStartRequest {
            account: sync_account,
        }
        .to_cbor();
        let st = stamp();
        let header = RecoveryProof::sign(
            &rec.signing_key(),
            HttpMethod::Post,
            &format!("{PUBLIC_URL}/v1/recovery/claims"),
            st.now_secs,
            st.jti,
            &body,
            rec.recovery_id(),
        )
        .unwrap()
        .to_header();
        let reply = session
            .send(HttpRequest {
                method: HttpMethod::Post,
                url: format!("{PUBLIC_URL}/v1/recovery/claims"),
                headers: vec![
                    ("content-type", "application/cbor".to_owned()),
                    ("obsidian-proof", header),
                ],
                body,
            })
            .unwrap();
        assert_eq!(reply.status, 403);
        assert_eq!(sync_error_code(&reply), SyncErrorCode::AccountBlocked);
    });
}

#[test]
fn ffi_sync_reports_account_blocked_and_preserves_local_vault() {
    both(|h| {
        let transport = ffi_transport(h, |_, _, _| {});
        let account = FfiAccount::sign_up(transport.clone());
        let vault_count = account.store.vaults().unwrap().len();
        assert_ne!(vault_count, 0);

        block(h, account.id, "abuse");
        let error = account.store.sync_now(transport.clone()).unwrap_err();
        assert_eq!(error, ObsidianError::AccountBlocked);

        let generic = ffi_transport(h, |_, _, response| {
            if response.status == 403 {
                response.body.clear();
            }
        });
        let error = account.store.sync_now(generic).unwrap_err();
        assert_eq!(error, ObsidianError::SyncHttp { status: 403 });
        assert_eq!(account.store.vaults().unwrap().len(), vault_count);

        unblock(h, account.id);
        account.store.sync_now(transport).unwrap();
    });
}

#[test]
fn hosted_sign_in_refuses_blocked_account_while_confirm_still_allows_deletion() {
    use std::os::unix::fs::PermissionsExt;

    let rt = tokio::runtime::Runtime::new().unwrap();
    let issuer = SigningKey::generate().unwrap();
    let key_dir = temp_dir();
    let keys_file = key_dir.join("hosted-keys");
    let kid = key_id(&issuer.verifying_key());
    std::fs::write(&keys_file, hex(&issuer.verifying_key().to_bytes())).unwrap();
    std::fs::set_permissions(&keys_file, std::fs::Permissions::from_mode(0o644)).unwrap();

    let mut urls = vec![sqlite_url(&key_dir)];
    if let Some(pg) = rt.block_on(postgres_url()) {
        urls.push(pg);
    }

    for url in urls {
        let dir = temp_dir();
        let mut cfg = config(&dir, url, obsidian_server::SignupMode::Closed);
        cfg.hosted_keys_file = Some(keys_file.clone());
        let server = rt.block_on(start(cfg));
        let sub: [u8; 16] = random_bytes().unwrap();

        let sign_token = |act: &str| {
            let now = now_secs();
            let body = encode(&IdentityBody {
                v: HOSTED_IDENTITY_VERSION,
                act: act.to_owned(),
                aud: PUBLIC_URL.to_owned(),
                exp: now + 120,
                iat: now,
                jti: ByteArray::new(random_bytes().unwrap()),
                kid: ByteArray::new(kid),
                mfa: true,
                sub: ByteArray::new(sub),
                kind: HOSTED_IDENTITY_KIND.to_owned(),
                auth_time: now,
            });
            let sig = issuer.sign(&[HOSTED_IDENTITY_LABEL.as_bytes(), &body].concat());
            format!(
                "{}.{}",
                data_encoding::BASE64URL_NOPAD.encode(&body),
                data_encoding::BASE64URL_NOPAD.encode(&sig.to_bytes()),
            )
        };

        let entered = rt.block_on(server.post(
            "/v1/auth/hosted",
            "10.8.0.1",
            &HostedSignInRequest {
                token: sign_token("enter"),
            },
        ));
        assert_eq!(entered.status, 200);
        let entered: obsidian_server::api::wire::HostedSignInResponse = entered.decode();
        let create_header = [(
            HOSTED_TICKET_HEADER,
            data_encoding::BASE64URL_NOPAD.encode(&entered.ticket.into_array()),
        )];
        let started = rt
            .block_on(start_sign_up(
                &server,
                "10.8.0.1",
                None,
                None,
                &create_header,
            ))
            .unwrap();
        let finished = rt.block_on(server.post_with(
            super::common::REGISTER_FINISH,
            "10.8.0.1",
            &create_header,
            &started.finish,
        ));
        assert_eq!(finished.status, 201);
        let finished: obsidian_server::api::wire::RegisterFinishResponse = finished.decode();
        let sign_in_ticket = finished.ticket.unwrap().into_array();
        let account = started.account;

        rt.block_on(block_account(&server.state.db, account.id, "abuse"))
            .unwrap();

        let blocked_enter = rt.block_on(server.post(
            "/v1/auth/hosted",
            "10.8.0.2",
            &HostedSignInRequest {
                token: sign_token("enter"),
            },
        ));
        assert_eq!(blocked_enter.status, 403);
        assert_eq!(api_error_code(&blocked_enter.body), "account-blocked");

        let sign_in_header = [(
            HOSTED_TICKET_HEADER,
            data_encoding::BASE64URL_NOPAD.encode(&sign_in_ticket),
        )];
        let started_login = rt
            .block_on(start_log_in(&server, &account, "10.8.0.3", &sign_in_header))
            .unwrap();
        let spent = match rt.block_on(finish_log_in(&server, "10.8.0.3", started_login)) {
            Ok(_) => panic!("blocked sign-in ticket must be refused"),
            Err(reply) => reply,
        };
        assert_eq!(spent.status, 403);
        assert_eq!(api_error_code(&spent.body), "account-blocked");

        let confirm = rt.block_on(server.post(
            "/v1/auth/hosted",
            "10.8.0.4",
            &HostedSignInRequest {
                token: sign_token("confirm"),
            },
        ));
        assert_eq!(confirm.status, 200);
        let confirm: obsidian_server::api::wire::HostedSignInResponse = confirm.decode();
        let confirm_header = [(
            HOSTED_TICKET_HEADER,
            data_encoding::BASE64URL_NOPAD.encode(&confirm.ticket.into_array()),
        )];
        let confirm_started = rt
            .block_on(start_log_in(&server, &account, "10.8.0.4", &confirm_header))
            .unwrap();
        let confirm_finished = rt
            .block_on(finish_log_in(&server, "10.8.0.4", confirm_started))
            .unwrap();
        let _ = confirm_finished;

        let _ = std::fs::remove_dir_all(&dir);
    }
    let _ = std::fs::remove_dir_all(&key_dir);
}
