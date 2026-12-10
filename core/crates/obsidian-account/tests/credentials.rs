use obsidian_account::{
    AccountError, AccountId, CredentialSetup, LoginClient, NewCredentials, OpaqueServer,
    RecoveryKit, RootKeySlot, SecretKey,
};
use obsidian_crypto::{Argon2Profile, RecoveryKey, SymmetricKey};

const ACCOUNT: AccountId = AccountId([0x0a; 16]);
const PROFILE: Argon2Profile = Argon2Profile::Constrained;
const EPOCH: u64 = 3;
const SERVER_URL: &str = "https://vault.example.com";
const OLD_PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "tr0ubador & three";

struct Server {
    opaque: OpaqueServer,
    record: Vec<u8>,
    password_slot: RootKeySlot,
}

impl Server {
    fn store(opaque: OpaqueServer, credentials: &NewCredentials) -> Self {
        Self {
            record: OpaqueServer::registration_record(&credentials.registration_upload).unwrap(),
            password_slot: credentials.server_slot.clone(),
            opaque,
        }
    }

    fn replace(&mut self, credentials: &NewCredentials) {
        self.record = OpaqueServer::registration_record(&credentials.registration_upload).unwrap();
        self.password_slot = credentials.server_slot.clone();
    }

    fn sign_in(
        &self,
        secret_key: &SecretKey,
        password: &str,
    ) -> Result<SymmetricKey, AccountError> {
        let (client, request) = LoginClient::start(secret_key, password)?;
        let (server_login, response) =
            self.opaque
                .start_login(ACCOUNT, Some(&self.record), &request)?;
        let outcome = client.finish(ACCOUNT, PROFILE, &response)?;
        server_login.finish(&outcome.finalization)?;
        self.password_slot
            .open_server_password(ACCOUNT, &outcome.export_key)
    }
}

fn finish(
    opaque: &OpaqueServer,
    setup: CredentialSetup,
    request: &[u8],
    root_key: &SymmetricKey,
) -> NewCredentials {
    let response = opaque.registration_response(ACCOUNT, request).unwrap();
    setup
        .finish(ACCOUNT, EPOCH, root_key, PROFILE, PROFILE, &response)
        .unwrap()
}

struct Account {
    server: Server,
    root_key: SymmetricKey,
    secret_key: SecretKey,
    local_slot: RootKeySlot,
    recovery_key: RecoveryKey,
    recovery_slot: RootKeySlot,
}

fn create_account() -> Account {
    let opaque = OpaqueServer::generate();
    let root_key = SymmetricKey::generate().unwrap();
    let (setup, request) = CredentialSetup::with_new_secret_key(OLD_PASSWORD).unwrap();
    let credentials = finish(&opaque, setup, &request, &root_key);
    let recovery_key = RecoveryKey::generate().unwrap();
    let recovery_slot = RootKeySlot::seal_recovery(
        ACCOUNT,
        EPOCH,
        &root_key,
        &recovery_key.sealing_key().unwrap().public_key(),
        &recovery_key.recovery_id(),
    )
    .unwrap();
    Account {
        server: Server::store(opaque, &credentials),
        root_key,
        local_slot: credentials.local_slot,
        secret_key: credentials.secret_key,
        recovery_key,
        recovery_slot,
    }
}

fn opens(key: Result<SymmetricKey, AccountError>, root_key: &SymmetricKey) -> bool {
    key.is_ok_and(|key| key.user_key_id() == root_key.user_key_id())
}

#[test]
fn a_new_account_has_three_slots_that_each_open_the_root_key() {
    let account = create_account();
    assert_eq!(account.local_slot.argon2_profile(), Some(PROFILE));
    assert_eq!(account.server.password_slot.epoch(), EPOCH);
    assert!(opens(
        account.server.sign_in(&account.secret_key, OLD_PASSWORD),
        &account.root_key
    ));
    assert!(opens(
        account
            .local_slot
            .open_local_password(ACCOUNT, &account.secret_key, OLD_PASSWORD),
        &account.root_key
    ));
    assert!(opens(
        account
            .recovery_slot
            .open_recovery(ACCOUNT, &account.recovery_key),
        &account.root_key
    ));
}

#[test]
fn a_new_device_signs_in_from_the_recovery_kit_and_then_unlocks_offline() {
    let account = create_account();
    let kit = RecoveryKit::new(
        ACCOUNT,
        SERVER_URL,
        SecretKey::from_bytes(*account.secret_key.to_bytes()),
        RecoveryKey::parse(&account.recovery_key.encode()).unwrap(),
    )
    .unwrap();
    let scanned = RecoveryKit::parse_qr_payload(&kit.qr_payload()).unwrap();
    assert_eq!(scanned.server(), SERVER_URL);

    let root_key = account
        .server
        .sign_in(scanned.secret_key(), OLD_PASSWORD)
        .unwrap();
    assert_eq!(root_key.user_key_id(), account.root_key.user_key_id());
    let device_slot = RootKeySlot::seal_local_password(
        ACCOUNT,
        EPOCH,
        &root_key,
        scanned.secret_key(),
        OLD_PASSWORD,
        PROFILE,
    )
    .unwrap();
    assert!(opens(
        device_slot.open_local_password(ACCOUNT, scanned.secret_key(), OLD_PASSWORD),
        &account.root_key
    ));
    let (_, recovery_key) = scanned.into_keys();
    assert!(opens(
        account.recovery_slot.open_recovery(ACCOUNT, &recovery_key),
        &account.root_key
    ));
}

#[test]
fn a_password_change_rewraps_the_slots_and_retires_the_old_password_online() {
    let mut account = create_account();
    let (setup, request) =
        CredentialSetup::with_new_password(&account.secret_key, NEW_PASSWORD).unwrap();
    let changed = finish(&account.server.opaque, setup, &request, &account.root_key);
    account.server.replace(&changed);

    assert_eq!(
        *changed.secret_key.to_bytes(),
        *account.secret_key.to_bytes()
    );
    assert_eq!(
        account
            .server
            .sign_in(&account.secret_key, OLD_PASSWORD)
            .err(),
        Some(AccountError::LoginFailed)
    );
    assert!(opens(
        account.server.sign_in(&account.secret_key, NEW_PASSWORD),
        &account.root_key
    ));
    assert!(opens(
        changed
            .local_slot
            .open_local_password(ACCOUNT, &account.secret_key, NEW_PASSWORD),
        &account.root_key
    ));
    assert_eq!(
        changed
            .local_slot
            .open_local_password(ACCOUNT, &account.secret_key, OLD_PASSWORD)
            .err(),
        Some(AccountError::WrongCredentials)
    );
    assert!(opens(
        account
            .recovery_slot
            .open_recovery(ACCOUNT, &account.recovery_key),
        &account.root_key
    ));
}

#[test]
fn another_device_keeps_the_old_password_offline_until_its_local_slot_is_replaced() {
    let mut account = create_account();
    let other_device_slot = account.local_slot;
    let (setup, request) =
        CredentialSetup::with_new_password(&account.secret_key, NEW_PASSWORD).unwrap();
    let changed = finish(&account.server.opaque, setup, &request, &account.root_key);
    account.server.replace(&changed);

    assert!(opens(
        other_device_slot.open_local_password(ACCOUNT, &account.secret_key, OLD_PASSWORD),
        &account.root_key
    ));
    let root_key = account
        .server
        .sign_in(&account.secret_key, NEW_PASSWORD)
        .unwrap();
    let replaced = RootKeySlot::seal_local_password(
        ACCOUNT,
        EPOCH,
        &root_key,
        &account.secret_key,
        NEW_PASSWORD,
        PROFILE,
    )
    .unwrap();
    assert_eq!(
        replaced
            .open_local_password(ACCOUNT, &account.secret_key, OLD_PASSWORD)
            .err(),
        Some(AccountError::WrongCredentials)
    );
}

#[test]
fn a_secret_key_rotation_retires_the_old_secret_key_online() {
    let mut account = create_account();
    let old_server_slot = account.server.password_slot.clone();
    let (setup, request) = CredentialSetup::with_new_secret_key(OLD_PASSWORD).unwrap();
    let rotated = finish(&account.server.opaque, setup, &request, &account.root_key);
    account.server.replace(&rotated);

    assert_ne!(
        *rotated.secret_key.to_bytes(),
        *account.secret_key.to_bytes()
    );
    assert_eq!(
        account
            .server
            .sign_in(&account.secret_key, OLD_PASSWORD)
            .err(),
        Some(AccountError::LoginFailed)
    );
    assert!(opens(
        account.server.sign_in(&rotated.secret_key, OLD_PASSWORD),
        &account.root_key
    ));
    assert_ne!(old_server_slot, rotated.server_slot);
    assert_eq!(
        rotated
            .local_slot
            .open_local_password(ACCOUNT, &account.secret_key, OLD_PASSWORD)
            .err(),
        Some(AccountError::WrongCredentials)
    );
    let kit = RecoveryKit::new(
        ACCOUNT,
        SERVER_URL,
        rotated.secret_key,
        RecoveryKey::parse(&account.recovery_key.encode()).unwrap(),
    )
    .unwrap();
    let scanned = RecoveryKit::parse_qr_payload(&kit.qr_payload()).unwrap();
    assert!(opens(
        account.server.sign_in(scanned.secret_key(), OLD_PASSWORD),
        &account.root_key
    ));
}

#[test]
fn another_device_keeps_the_old_secret_key_offline_until_its_local_slot_is_replaced() {
    let mut account = create_account();
    let other_device_slot = account.local_slot;
    let (setup, request) = CredentialSetup::with_new_secret_key(OLD_PASSWORD).unwrap();
    let rotated = finish(&account.server.opaque, setup, &request, &account.root_key);
    account.server.replace(&rotated);

    assert!(opens(
        other_device_slot.open_local_password(ACCOUNT, &account.secret_key, OLD_PASSWORD),
        &account.root_key
    ));
    assert_eq!(
        other_device_slot
            .open_local_password(ACCOUNT, &rotated.secret_key, OLD_PASSWORD)
            .err(),
        Some(AccountError::WrongCredentials)
    );
}
