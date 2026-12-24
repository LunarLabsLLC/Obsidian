use obsidian_account::{AccountDeletion, CredentialChange, RegistrationClient};
use obsidian_server::admin::session::ConsoleSignIn;
use obsidian_server::api::wire::{
    CredentialChangeFinishRequest, CredentialChangeStartRequest, CredentialChangeStartResponse,
};
use obsidian_sync::auth::AccountDeletionRequest;
use serde_bytes::ByteBuf;

use super::*;

#[test]
fn one_ticket_finishes_one_of_two_logins() {
    on_both(|hosted| {
        for _ in 0..3 {
            let (account, ticket) = hosted.signed_up(person());
            let headers = presented(&ticket);
            let (one, two) = (next_ip(), next_ip());
            let (first, second) = hosted.h.rt.block_on(async {
                let first = start_log_in(&hosted.h.server, &account, &one, &headers).await;
                let second = start_log_in(&hosted.second, &account, &two, &headers).await;
                tokio::join!(
                    finish_log_in(&hosted.h.server, &one, first.unwrap()),
                    finish_log_in(&hosted.second, &two, second.unwrap()),
                )
            });
            let (won, lost) = match (first, second) {
                (Ok(won), Err(lost)) | (Err(lost), Ok(won)) => (won, lost),
                (first, second) => panic!("{} {}", first.is_ok(), second.is_ok()),
            };
            refused(&lost, 401, "ticket-invalid");
            let key = SigningKey::generate().unwrap();
            hosted
                .h
                .rt
                .block_on(enrol(&hosted.h.server, &account, &won, &key));
            refused(
                &hosted.log_in(&account, &ticket).err().unwrap(),
                401,
                "ticket-invalid",
            );
        }
    });
}

#[test]
fn a_ticket_opens_only_its_own_account_and_buys_no_other_ticket() {
    let hosted = Hosted::sqlite();
    let (account, ticket) = hosted.signed_up(person());
    let (other, _) = hosted.signed_up(person());
    let login = |account: &Account, ticket: &Ticket| {
        refused(
            &hosted.log_in(account, ticket).err().unwrap(),
            401,
            "ticket-invalid",
        );
    };
    login(&other, &ticket);
    login(&account, &hosted.create_ticket(person()));
    login(&account, &[0; 32]);
    let bare = start_log_in(&hosted.h.server, &account, CLIENT_IP, &[]);
    refused(
        &hosted.h.rt.block_on(bare).err().unwrap(),
        401,
        "ticket-invalid",
    );
    refused(
        &hosted.start_sign_up(&ticket, None).err().unwrap(),
        401,
        "ticket-invalid",
    );
    refused(
        &hosted.present_token(BASE64URL_NOPAD.encode(&ticket)),
        401,
        "unauthorized",
    );
    hosted.log_in(&account, &ticket).unwrap();
}

pub(super) fn enrol_with(hosted: &Hosted, owner: &Owner, login: &LogIn) -> u16 {
    let key = SigningKey::generate().unwrap();
    let kind = obsidian_account::DeviceKind::Native;
    let request = common::enrolment_request(&owner.account, login, &key, kind);
    let sent = hosted
        .h
        .server
        .post("/v1/auth/devices", CLIENT_IP, &request);
    hosted.h.rt.block_on(sent).status.as_u16()
}

pub(super) fn change_with(hosted: &Hosted, owner: &Owner, login: &LogIn) -> u16 {
    let account = owner.account.id;
    let (client, request) =
        RegistrationClient::start(&owner.account.secret_key, common::PASSWORD).unwrap();
    let started = hosted.h.rt.block_on(hosted.h.server.post(
        "/v1/auth/opaque/change/start",
        CLIENT_IP,
        &CredentialChangeStartRequest {
            login: ByteArray::new(login.login),
            request: ByteBuf::from(request),
        },
    ));
    if started.status.as_u16() != 200 {
        return started.status.as_u16();
    }
    let response: CredentialChangeStartResponse = started.decode();
    let outcome = client
        .finish(account, common::PROFILE, &response.response)
        .unwrap();
    let server_slot = obsidian_account::RootKeySlot::seal_server_password(
        account,
        common::EPOCH,
        &owner.account.root_key,
        &outcome.export_key,
    )
    .unwrap()
    .to_cbor();
    let mac = CredentialChange {
        account,
        login: login.login,
        profile: common::PROFILE,
        upload: &outcome.upload,
        server_slot: &server_slot,
    }
    .authenticate(&login.session_key);
    let sent = hosted.h.rt.block_on(hosted.h.server.post(
        "/v1/auth/opaque/change/finish",
        CLIENT_IP,
        &CredentialChangeFinishRequest {
            mac: ByteArray::new(mac),
            login: ByteArray::new(login.login),
            upload: ByteBuf::from(outcome.upload),
            profile: common::PROFILE.name().to_owned(),
            server_slot: ByteBuf::from(server_slot),
        },
    ));
    sent.status.as_u16()
}

pub(super) fn delete_with(hosted: &Hosted, owner: &Owner, device: &Device, login: &LogIn) -> u16 {
    let path = "/v1/account/deletion";
    let mac = AccountDeletion {
        account: owner.account.id,
        login: login.login,
        device: device.client.state().device().0,
    }
    .authenticate(&login.session_key);
    let body = encode(&AccountDeletionRequest {
        login: ByteArray::new(login.login),
        mac: ByteArray::new(mac),
    });
    let proof = signed_proof(device, HttpMethod::Post, path, &body);
    hosted
        .h
        .session()
        .send(HttpRequest {
            method: HttpMethod::Post,
            url: format!("{PUBLIC_URL}{path}"),
            headers: vec![
                ("obsidian-proof", proof.to_header()),
                ("content-type", "application/cbor".to_owned()),
            ],
            body,
        })
        .unwrap()
        .status
}

pub(super) fn console_with(hosted: &Hosted, owner: &Owner, code: &str, login: &LogIn) -> u16 {
    let path = "/v1/admin/session";
    let body = encode(&ConsoleSignIn {
        code: code.to_owned(),
        login: ByteArray::new(login.login),
    });
    let proof = common::proof(
        &owner.key,
        owner.account.id,
        owner.device,
        HttpMethod::Post,
        path,
        &body,
        now_secs(),
    );
    let headers = [
        ("obsidian-proof", proof),
        ("content-type", "application/cbor".to_owned()),
    ];
    let server = &hosted.h.server;
    let sent = server.send(Method::POST, path, CLIENT_IP, &headers, body);
    hosted.h.rt.block_on(sent).status.as_u16()
}

#[test]
fn a_session_does_only_what_its_ticket_was_issued_for() {
    on_both(|hosted| {
        let sub = person();
        let owner = hosted.unfinished(sub);
        let device = first_device(&hosted.h, &mut hosted.h.session(), &owner);
        let state = &hosted.h.server.state;
        let granted =
            obsidian_server::admin::operator::grant(&state.db, &state.sealer, owner.account.id);
        let admin = hosted.h.rt.block_on(granted).unwrap();
        let session = |act: &str| {
            let ticket = hosted.login_ticket(sub, act, owner.account.id);
            hosted.log_in(&owner.account, &ticket).unwrap()
        };

        assert_eq!(enrol_with(hosted, &owner, &session("enter")), 201);
        assert_eq!(change_with(hosted, &owner, &session("enter")), 401);
        assert_eq!(delete_with(hosted, &owner, &device, &session("enter")), 401);

        assert_eq!(enrol_with(hosted, &owner, &session("confirm")), 401);
        let code = |n: usize| admin.recovery_codes[n].as_str();
        assert_eq!(
            console_with(hosted, &owner, code(0), &session("confirm")),
            401
        );
        assert_eq!(
            console_with(hosted, &owner, code(1), &session("enter")),
            200
        );
        assert_eq!(change_with(hosted, &owner, &session("confirm")), 204);
        let deleted = delete_with(hosted, &owner, &device, &session("confirm"));
        assert!((200..300).contains(&deleted), "{deleted}");
    });
}

#[test]
fn an_account_without_a_link_cannot_set_up_sync_on_a_hosted_server() {
    let hosted = Hosted::sqlite();
    let mut local = hosted.h.server.config.clone();
    local.hosted_keys_file = None;
    local.signup = SignupMode::Open;
    let rt = Runtime::new().unwrap();
    let server = rt.block_on(start(local));
    let local = Harness { rt, server };
    let owner = local.owner();
    let send = |h: &Harness| {
        let request = account_creation(&local, &owner);
        h.rt.block_on(send_over_http(&h.server.app, &request))
            .unwrap()
            .status
    };
    assert_eq!(send(&hosted.h), 401);
    assert_eq!(send(&local), 201);
}
