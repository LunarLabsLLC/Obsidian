use obsidian_account::{
    AccountId, DeviceEnrolment, DeviceKind, LoginClient, OpaqueServer, RegistrationClient,
    SecretKey, SessionKey,
};
use obsidian_crypto::{Argon2Profile, SigningKey};

const ACCOUNT: AccountId = AccountId([0x2c; 16]);
const PROFILE: Argon2Profile = Argon2Profile::Constrained;
const PASSWORD: &str = "correct horse battery staple";

fn sessions() -> (SessionKey, SessionKey) {
    let opaque = OpaqueServer::generate();
    let secret_key = SecretKey::generate().unwrap();
    let (registration, request) = RegistrationClient::start(&secret_key, PASSWORD).unwrap();
    let response = opaque.registration_response(ACCOUNT, &request).unwrap();
    let upload = registration
        .finish(ACCOUNT, PROFILE, &response)
        .unwrap()
        .upload;
    let record = OpaqueServer::registration_record(&upload).unwrap();
    let (client, request) = LoginClient::start(&secret_key, PASSWORD).unwrap();
    let (server, response) = opaque
        .start_login(ACCOUNT, Some(&record), &request)
        .unwrap();
    let outcome = client.finish(ACCOUNT, PROFILE, &response).unwrap();
    let server_session = server.finish(&outcome.finalization).unwrap();
    (outcome.session_key, server_session)
}

fn enrolment(device: &SigningKey) -> DeviceEnrolment {
    DeviceEnrolment {
        account: ACCOUNT,
        login: [0x51; 16],
        signing_key: device.verifying_key(),
        kind: DeviceKind::Native,
    }
}

#[test]
fn the_server_accepts_an_enrolment_bound_to_its_login_session() {
    let (client_session, server_session) = sessions();
    let device = SigningKey::generate().unwrap();
    let (mac, signature) = enrolment(&device)
        .authenticate(&client_session, &device)
        .unwrap();
    enrolment(&device)
        .verify(&server_session, &mac, &signature)
        .unwrap();
}

#[test]
fn a_changed_field_another_session_or_another_key_is_refused() {
    let (client_session, server_session) = sessions();
    let (_, other_session) = sessions();
    let device = SigningKey::generate().unwrap();
    let (mac, signature) = enrolment(&device)
        .authenticate(&client_session, &device)
        .unwrap();

    let browser = DeviceEnrolment {
        kind: DeviceKind::Browser,
        ..enrolment(&device)
    };
    assert!(browser.verify(&server_session, &mac, &signature).is_err());
    let other_login = DeviceEnrolment {
        login: [0x52; 16],
        ..enrolment(&device)
    };
    assert!(
        other_login
            .verify(&server_session, &mac, &signature)
            .is_err()
    );
    assert!(
        enrolment(&device)
            .verify(&other_session, &mac, &signature)
            .is_err()
    );

    let other_device = SigningKey::generate().unwrap();
    assert!(
        enrolment(&device)
            .authenticate(&client_session, &other_device)
            .is_err()
    );
    let foreign_signature = other_device.sign(b"obsidian/v1/device-enrolment");
    assert!(
        enrolment(&device)
            .verify(&server_session, &mac, &foreign_signature)
            .is_err()
    );
}

#[test]
fn device_kinds_round_trip_by_name() {
    for kind in [DeviceKind::Native, DeviceKind::Browser] {
        assert_eq!(DeviceKind::from_name(kind.name()), Some(kind));
    }
    assert_eq!(DeviceKind::from_name("Browser"), None);
}
