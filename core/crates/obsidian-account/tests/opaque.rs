use obsidian_account::{
    AccountError, AccountId, ExportKey, LoginClient, LoginOutcome, OpaqueServer,
    RegistrationClient, RootKeySlot, SecretKey, SessionKey,
};
use obsidian_crypto::{Argon2Profile, SymmetricKey};

const ACCOUNT: AccountId = AccountId([0x0a; 16]);
const OTHER_ACCOUNT: AccountId = AccountId([0x0b; 16]);
const PROFILE: Argon2Profile = Argon2Profile::Constrained;
const PASSWORD: &str = "correct horse battery staple";

fn register(
    server: &OpaqueServer,
    account: AccountId,
    secret_key: &SecretKey,
    password: &str,
) -> (Vec<u8>, ExportKey) {
    let (client, request) = RegistrationClient::start(secret_key, password).unwrap();
    let response = server.registration_response(account, &request).unwrap();
    let outcome = client.finish(account, PROFILE, &response).unwrap();
    (
        OpaqueServer::registration_record(&outcome.upload).unwrap(),
        outcome.export_key,
    )
}

fn login(
    server: &OpaqueServer,
    account: AccountId,
    record: Option<&[u8]>,
    secret_key: &SecretKey,
    password: &str,
    profile: Argon2Profile,
) -> Result<(LoginOutcome, SessionKey), AccountError> {
    let (client, request) = LoginClient::start(secret_key, password)?;
    let (server_login, response) = server.start_login(account, record, &request)?;
    let outcome = client.finish(account, profile, &response)?;
    let session_key = server_login.finish(&outcome.finalization)?;
    Ok((outcome, session_key))
}

#[test]
fn rfc_9807_c_1_1_messages_match_the_server_wire_format() {
    let request =
        hex::decode("5059ff249eb1551b7ce4991f3336205bde44a105a032e747d21bf382e75f7a71").unwrap();
    let ke1 = hex::decode(concat!(
        "c4dedb0ba6ed5d965d6f250fbe554cd45cba5dfcce3ce836e4aee778aa3cd44d",
        "da7e07376d6d6f034cfa9bb537d11b8c6b4238c334333d1f0aebb380cae6a6cc6e29b",
        "ee50701498605b2c085d7b241ca15ba5c32027dd21ba420b94ce60da326",
    ))
    .unwrap();
    let upload = hex::decode(concat!(
        "76a845464c68a5d2f7e442436bb1424953b17d3e2e289ccbaccafb57ac5c3675",
        "1ac5844383c7708077dea41cbefe2fa15724f449e535dd7dd562e66f5ecfb958",
        "64eadddec9db5874959905117dad40a4524111849799281fefe3c51fa82785c5",
        "ac13171b2f17bc2c74997f0fce1e1f35bec6b91fe2e12dbd323d23ba7a38dfec",
        "634b0f5b96109c198a8027da51854c35bee90d1e1c781806d07d49b76de6a28b",
        "8d9e9b6c93b9f8b64d16dddd9c5bfb5fea48ee8fd2f75012a8b308605cdd8ba5",
    ))
    .unwrap();

    let server = OpaqueServer::generate();
    let response = server.registration_response(ACCOUNT, &request).unwrap();
    assert_eq!(response.len(), 64);
    let record = OpaqueServer::registration_record(&upload).unwrap();
    assert_eq!(record, upload);
    let (_, ke2) = server.start_login(ACCOUNT, Some(&record), &ke1).unwrap();
    assert_eq!(ke2.len(), 320);
}

#[test]
fn login_agrees_on_the_session_key_and_reproduces_the_export_key() {
    let server = OpaqueServer::generate();
    let secret_key = SecretKey::generate().unwrap();
    let (record, export_key) = register(&server, ACCOUNT, &secret_key, PASSWORD);
    let root_key = SymmetricKey::generate().unwrap();
    let slot = RootKeySlot::seal_server_password(ACCOUNT, 0, &root_key, &export_key).unwrap();

    let (outcome, server_session) = login(
        &server,
        ACCOUNT,
        Some(&record),
        &secret_key,
        PASSWORD,
        PROFILE,
    )
    .unwrap();

    assert_eq!(outcome.session_key.as_bytes(), server_session.as_bytes());
    let opened = slot
        .open_server_password(ACCOUNT, &outcome.export_key)
        .unwrap();
    assert_eq!(opened.user_key_id(), root_key.user_key_id());
}

#[test]
fn a_wrong_password_fails_login() {
    let server = OpaqueServer::generate();
    let secret_key = SecretKey::generate().unwrap();
    let (record, _) = register(&server, ACCOUNT, &secret_key, PASSWORD);
    assert_eq!(
        login(
            &server,
            ACCOUNT,
            Some(&record),
            &secret_key,
            "correct horse battery stapler",
            PROFILE
        )
        .err(),
        Some(AccountError::LoginFailed)
    );
}

#[test]
fn the_right_password_with_a_wrong_secret_key_fails_login() {
    let server = OpaqueServer::generate();
    let secret_key = SecretKey::generate().unwrap();
    let (record, _) = register(&server, ACCOUNT, &secret_key, PASSWORD);
    let other_key = SecretKey::generate().unwrap();
    assert_eq!(
        login(
            &server,
            ACCOUNT,
            Some(&record),
            &other_key,
            PASSWORD,
            PROFILE
        )
        .err(),
        Some(AccountError::LoginFailed)
    );
}

#[test]
fn an_unknown_account_gets_a_fake_response_and_fails_only_at_the_client() {
    let server = OpaqueServer::generate();
    let secret_key = SecretKey::generate().unwrap();
    let (client, request) = LoginClient::start(&secret_key, PASSWORD).unwrap();
    let (_, response) = server.start_login(ACCOUNT, None, &request).unwrap();
    assert_eq!(
        client.finish(ACCOUNT, PROFILE, &response).err(),
        Some(AccountError::LoginFailed)
    );
}

#[test]
fn a_record_served_under_another_account_id_fails_login() {
    let server = OpaqueServer::generate();
    let secret_key = SecretKey::generate().unwrap();
    let (record, _) = register(&server, ACCOUNT, &secret_key, PASSWORD);
    assert_eq!(
        login(
            &server,
            OTHER_ACCOUNT,
            Some(&record),
            &secret_key,
            PASSWORD,
            PROFILE
        )
        .err(),
        Some(AccountError::LoginFailed)
    );
}

#[test]
fn a_different_key_stretching_profile_fails_login() {
    let server = OpaqueServer::generate();
    let secret_key = SecretKey::generate().unwrap();
    let (record, _) = register(&server, ACCOUNT, &secret_key, PASSWORD);
    assert_eq!(
        login(
            &server,
            ACCOUNT,
            Some(&record),
            &secret_key,
            PASSWORD,
            Argon2Profile::Standard
        )
        .err(),
        Some(AccountError::LoginFailed)
    );
}

#[test]
fn nfkc_equivalent_passwords_log_in() {
    let server = OpaqueServer::generate();
    let secret_key = SecretKey::generate().unwrap();
    let (record, _) = register(&server, ACCOUNT, &secret_key, "caf\u{e9} \u{fb01}");
    assert!(
        login(
            &server,
            ACCOUNT,
            Some(&record),
            &secret_key,
            "cafe\u{301} fi",
            PROFILE
        )
        .is_ok()
    );
}

#[test]
fn the_server_setup_survives_serialization() {
    let server = OpaqueServer::generate();
    let secret_key = SecretKey::generate().unwrap();
    let (record, _) = register(&server, ACCOUNT, &secret_key, PASSWORD);
    let restored = OpaqueServer::from_bytes(&server.to_bytes()).unwrap();
    assert!(
        login(
            &restored,
            ACCOUNT,
            Some(&record),
            &secret_key,
            PASSWORD,
            PROFILE
        )
        .is_ok()
    );
    assert_eq!(
        OpaqueServer::from_bytes(&server.to_bytes()[1..]).err(),
        Some(AccountError::OpaqueMessage)
    );
    let other = OpaqueServer::generate();
    assert_eq!(
        login(
            &other,
            ACCOUNT,
            Some(&record),
            &secret_key,
            PASSWORD,
            PROFILE
        )
        .err(),
        Some(AccountError::LoginFailed)
    );
}

fn extended(bytes: &[u8]) -> Vec<u8> {
    let mut extended = bytes.to_vec();
    extended.push(0);
    extended
}

#[test]
fn trailing_bytes_after_any_opaque_message_are_refused() {
    let refused = Some(AccountError::OpaqueMessage);
    let server = OpaqueServer::generate();
    assert_eq!(
        OpaqueServer::from_bytes(&extended(&server.to_bytes())).err(),
        refused
    );

    let secret_key = SecretKey::generate().unwrap();
    let (client, request) = RegistrationClient::start(&secret_key, PASSWORD).unwrap();
    assert_eq!(
        server
            .registration_response(ACCOUNT, &extended(&request))
            .err(),
        refused
    );
    let response = server.registration_response(ACCOUNT, &request).unwrap();
    let (retry, _) = RegistrationClient::start(&secret_key, PASSWORD).unwrap();
    let retry_response = server.registration_response(ACCOUNT, &request).unwrap();
    assert_eq!(
        retry
            .finish(ACCOUNT, PROFILE, &extended(&retry_response))
            .err(),
        refused
    );
    let upload = client.finish(ACCOUNT, PROFILE, &response).unwrap().upload;
    assert_eq!(
        OpaqueServer::registration_record(&extended(&upload)).err(),
        refused
    );
    let record = OpaqueServer::registration_record(&upload).unwrap();

    let (client, request) = LoginClient::start(&secret_key, PASSWORD).unwrap();
    assert_eq!(
        server
            .start_login(ACCOUNT, Some(&extended(&record)), &request)
            .err(),
        refused
    );
    assert_eq!(
        server
            .start_login(ACCOUNT, Some(&record), &extended(&request))
            .err(),
        refused
    );
    let (server_login, response) = server
        .start_login(ACCOUNT, Some(&record), &request)
        .unwrap();
    assert_eq!(
        LoginClient::start(&secret_key, PASSWORD)
            .unwrap()
            .0
            .finish(ACCOUNT, PROFILE, &extended(&response))
            .err(),
        refused
    );
    let finalization = client
        .finish(ACCOUNT, PROFILE, &response)
        .unwrap()
        .finalization;
    assert_eq!(server_login.finish(&extended(&finalization)).err(), refused);
}

#[test]
fn malformed_and_tampered_messages_are_rejected() {
    let server = OpaqueServer::generate();
    let secret_key = SecretKey::generate().unwrap();
    let (record, _) = register(&server, ACCOUNT, &secret_key, PASSWORD);

    let (_, request) = RegistrationClient::start(&secret_key, PASSWORD).unwrap();
    assert_eq!(
        server.registration_response(ACCOUNT, &request[1..]).err(),
        Some(AccountError::OpaqueMessage)
    );
    assert_eq!(
        OpaqueServer::registration_record(&[0u8; 8]).err(),
        Some(AccountError::OpaqueMessage)
    );
    assert_eq!(
        server
            .start_login(ACCOUNT, Some(&record[1..]), &request)
            .err(),
        Some(AccountError::OpaqueMessage)
    );

    let (client, request) = LoginClient::start(&secret_key, PASSWORD).unwrap();
    assert_eq!(
        server
            .start_login(ACCOUNT, Some(&record), &request[1..])
            .err(),
        Some(AccountError::OpaqueMessage)
    );
    let (server_login, response) = server
        .start_login(ACCOUNT, Some(&record), &request)
        .unwrap();
    assert_eq!(
        LoginClient::start(&secret_key, PASSWORD)
            .unwrap()
            .0
            .finish(ACCOUNT, PROFILE, &response[1..])
            .err(),
        Some(AccountError::OpaqueMessage)
    );
    let mut tampered = response.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        LoginClient::start(&secret_key, PASSWORD)
            .unwrap()
            .0
            .finish(ACCOUNT, PROFILE, &tampered)
            .err(),
        Some(AccountError::LoginFailed)
    );
    let mut finalization = client
        .finish(ACCOUNT, PROFILE, &response)
        .unwrap()
        .finalization;
    finalization[0] ^= 1;
    assert_eq!(
        server_login.finish(&finalization).err(),
        Some(AccountError::LoginFailed)
    );
}

#[test]
fn empty_and_oversized_passwords_are_refused_before_any_message() {
    let secret_key = SecretKey::generate().unwrap();
    let oversized = "a".repeat(obsidian_account::MAX_PASSWORD_LEN + 1);
    for password in ["", oversized.as_str()] {
        assert_eq!(
            RegistrationClient::start(&secret_key, password).err(),
            Some(AccountError::InvalidPassword)
        );
        assert_eq!(
            LoginClient::start(&secret_key, password).err(),
            Some(AccountError::InvalidPassword)
        );
    }
}
