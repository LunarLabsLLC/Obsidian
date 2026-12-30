use obsidian_account::SecretKey;
use obsidian_cli::error::CliError;
use obsidian_cli::net::auth::{self, PROFILE, Registration};
use obsidian_cli::net::http::{Http, refusal};
use obsidian_sync::auth::normalize_email;
use obsidian_sync::session::{
    HttpRequest, HttpResponse, Session as SyncSession, SessionError, SyncOutcome, Transport, stamp,
};
use obsidian_sync::{Client, RequestProof, ServerInfo, SignIn, SyncError, whole_registry};
use obsidian_vault::{AccountCredential, Protection, SyncState, VaultError, VaultStore};
use serde::Serialize;

use crate::error::{AppError, AppResult};
use crate::vault::account::{Profile, parse_secret_key};
use crate::vault::{Live, Open, Session};

pub struct LiveTransport<'a, T> {
    inner: T,
    live: Live<'a>,
}

impl<'a, T: Transport> LiveTransport<'a, T> {
    pub fn new(inner: T, live: Live<'a>) -> Self {
        Self { inner, live }
    }
}

impl<T: Transport> Transport for LiveTransport<'_, T> {
    fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
        if !self.live.holds() {
            return Err(SessionError::Unreachable);
        }
        let response = self.inner.send(request)?;
        if self.live.holds() {
            Ok(response)
        } else {
            Err(SessionError::Unreachable)
        }
    }
}

fn email(raw: &str) -> AppResult<String> {
    normalize_email(raw).ok_or_else(|| AppError::Invalid(format!("{raw} is not an email address")))
}

fn account_id(raw: &str) -> AppResult<obsidian_account::AccountId> {
    obsidian_account::AccountId::parse(raw)
        .ok_or_else(|| AppError::Invalid(obsidian_account::ACCOUNT_ID_REFUSED.to_owned()))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

pub(crate) fn expect_ok(response: HttpResponse) -> AppResult<Vec<u8>> {
    if (200..300).contains(&response.status) {
        Ok(response.body)
    } else {
        Err(refusal(&response).into())
    }
}

fn sync_error(error: impl std::fmt::Display) -> AppError {
    AppError::Failed(error.to_string())
}

pub fn linked(store: &VaultStore) -> AppResult<(Client, Http)> {
    let client = Client::open(store).map_err(|_| AppError::Invalid("not linked".to_owned()))?;
    let (server, _) = client
        .state()
        .server_pin()
        .ok_or_else(|| AppError::Invalid("not linked".to_owned()))?;
    let http = crate::net::http(server)?;
    Ok((client, http))
}

pub fn signup(
    store: &mut VaultStore,
    live: Live<'_>,
    account_id: obsidian_account::AccountId,
    url: &str,
    email_address: Option<&str>,
    all_devices_updated: bool,
    credential: AccountCredential<'_>,
) -> AppResult<(String, Option<String>)> {
    store.require_confirmed_recovery_key()?;
    store.require_sign_up_room()?;
    if !all_devices_updated && store.holds_restored_vault_key()? {
        return Err(AppError::RestoredVaultsNeedUpdates);
    }
    let http = crate::net::http(url)?;
    let email = email_address.map(email).transpose()?;
    let pinned = store.linked_server().map(str::to_owned);
    if let Some(pinned) = pinned.as_deref()
        && pinned != http.server
    {
        return Err(AppError::Invalid(format!(
            "this vault is already being linked to {pinned}"
        )));
    }
    http.require_current_server()?;
    live.check()?;
    if pinned.is_none() {
        let (root_key, epoch) = store.account_root_key(credential)?;
        let recovery = store.recovery_target().ok_or_else(|| {
            AppError::Invalid("this vault has no recovery key; it cannot be linked".to_owned())
        })?;
        let registered = auth::register_while(
            &http,
            &Registration {
                email: email.as_deref(),
                account: account_id,
                epoch,
                root_key: &root_key,
                recovery,
            },
            credential.secret_key,
            credential.password,
            || live.holds(),
        );
        live.check()?;
        registered?;
    }
    let login = auth::login_while(
        &http,
        account_id,
        credential.secret_key,
        credential.password,
        || live.holds(),
    );
    live.check()?;
    let login = login.map_err(auth::registered_elsewhere)?;
    let existing = pinned
        .as_ref()
        .map(|_| Client::open(store).map_err(sync_error))
        .transpose()?;
    if login.finished.identity.is_none()
        || existing
            .as_ref()
            .is_none_or(|client| client.state().registry_receipt().is_none())
    {
        store.require_matching_signup_key(&login.root_key().map_err(CliError::from)?)?;
        live.check()?;
    }
    let mut session = SyncSession::new(LiveTransport::new(&http, live));
    let mut client = match existing {
        Some(client) => client,
        None => {
            let info =
                ServerInfo::from_cbor(&expect_ok(http.get("/v1/info")?)?).map_err(sync_error)?;
            live.check()?;
            Client::turn_on_sync(store, &http.server, info.receipt_key).map_err(sync_error)?
        }
    };
    if client.state().registry_receipt().is_none() {
        live.check()?;
        let (owner_key, owner_device) = auth::enrol(&http, &login)?;
        live.check()?;
        session
            .register(&mut client, store, |request| {
                let stamp = stamp()?;
                Ok(RequestProof::sign(
                    &owner_key,
                    request.method,
                    &request.url,
                    stamp.now_secs,
                    stamp.jti,
                    &request.body,
                    obsidian_vault::AccountId(account_id.0),
                    obsidian_vault::DeviceId(owner_device),
                )?
                .to_header())
            })
            .map_err(sync_error)?;
    }
    session.push(&mut client, store).map_err(sync_error)?;
    if login.finished.identity.is_none() {
        session
            .store_sign_in_identity(&mut client, store, credential)
            .map_err(|error| session_error(&http.server, error))?;
    }
    Ok((http.server.clone(), email))
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
enum SyncPresentation {
    Synced,
    Maintenance { banner: Option<String> },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Synced {
    pub server: String,
    pub items: usize,
    #[serde(flatten)]
    presentation: SyncPresentation,
}

fn sync_linked(
    session: &mut SyncSession<impl Transport>,
    client: &mut Client,
    store: &mut VaultStore,
) -> Result<SyncPresentation, SessionError> {
    Ok(
        match session.sync_unless_maintenance(client, store, None)? {
            SyncOutcome::Synced => SyncPresentation::Synced,
            SyncOutcome::Maintenance { banner } => SyncPresentation::Maintenance { banner },
        },
    )
}

fn session_error(server: &str, error: SessionError) -> AppError {
    match error {
        SessionError::Unreachable => AppError::Unreachable(server.to_owned()),
        SessionError::Refused {
            status: 410,
            code: Some(obsidian_sync::SyncErrorCode::AccountGone),
        } => AppError::AccountGone,
        SessionError::Refused {
            status: 403,
            code: Some(obsidian_sync::SyncErrorCode::AccountBlocked),
        } => AppError::AccountBlocked,
        SessionError::Refused { status: 503, .. } => AppError::SyncUnavailable,
        SessionError::Sync(SyncError::Vault(VaultError::VaultLimit)) => AppError::VaultLimit,
        other => sync_error(other),
    }
}

pub fn over_sync<V>(
    store: &mut VaultStore,
    live: Live<'_>,
    work: impl FnOnce(
        &mut SyncSession<LiveTransport<'_, &Http>>,
        &mut Client,
        &mut VaultStore,
    ) -> Result<V, SessionError>,
) -> AppResult<V> {
    let (mut client, http) = linked(store)?;
    let mut session = SyncSession::new(LiveTransport::new(&http, live));
    work(&mut session, &mut client, store).map_err(|error| session_error(&http.server, error))
}

pub fn sync(store: &mut VaultStore, live: Live<'_>) -> AppResult<Synced> {
    let (mut client, http) = linked(store)?;
    let mut session = SyncSession::new(LiveTransport::new(&http, live));
    let presentation = sync_linked(&mut session, &mut client, store)
        .map_err(|error| session_error(&http.server, error))?;
    let items = store
        .vaults()
        .into_iter()
        .map(|(vault, _)| store.items(vault).map_or(0, |items| items.len()))
        .sum();
    Ok(Synced {
        server: http.server,
        items,
        presentation,
    })
}

pub fn unsynced(store: &VaultStore) -> AppResult<usize> {
    let local = store.sync_state()?;
    let synced = store.sync_checkpoint()?;
    let records = |state: &SyncState, vault| {
        state
            .vault_snapshot(vault)
            .map(|(_, records)| records)
            .unwrap_or_default()
    };
    Ok(store
        .vaults()
        .into_iter()
        .map(|(vault, _)| {
            let known = records(&synced, vault);
            records(&local, vault)
                .into_iter()
                .filter(|record| !known.contains(record))
                .count()
        })
        .sum())
}

impl Session {
    pub fn unsynced_changes(&self) -> AppResult<Option<usize>> {
        match self.with(|open| match open.store.linked_server() {
            Some(_) => unsynced(&open.store).map(Some),
            None => Ok(None),
        }) {
            Err(AppError::Locked) => Ok(None),
            outcome => outcome,
        }
    }

    pub fn sign_in(
        &self,
        url: &str,
        account: &str,
        password: &str,
        typed_key: &str,
    ) -> AppResult<()> {
        let opening = self.opening();
        let _operation = self.account_operation();
        opening.check()?;
        if self.store_path().exists() {
            return Err(AppError::Invalid(
                "a vault already exists on this device".to_owned(),
            ));
        }
        let http = crate::net::http(url)?;
        let account = account_id(account)?;
        let secret_key: SecretKey = parse_secret_key(typed_key, account, true)?;
        let login = auth::login_while(&http, account, &secret_key, password, || opening.holds());
        opening.check()?;
        let login = login?;
        let root_key = login.root_key().map_err(CliError::from)?;
        let identity = login.finished.identity.as_deref().ok_or_else(|| {
            AppError::Invalid(
                "this account has not finished setting up on its first device".to_owned(),
            )
        })?;
        let sign_in = SignIn::new(
            http.server.clone(),
            obsidian_vault::AccountId(account.0),
            (root_key, login.root_epoch().map_err(CliError::from)?),
            identity,
            login
                .finished
                .recovery
                .clone()
                .map(serde_bytes::ByteBuf::into_vec),
            now_ms(),
        )
        .map_err(sync_error)?;
        let failed = |error: SessionError| match opening.check() {
            Ok(()) => sync_error(error),
            Err(locked) => locked,
        };
        let mut session = SyncSession::new(LiveTransport::new(&http, opening));
        let entries = whole_registry(|after| {
            let proof = sign_in
                .registry_request(after, stamp().map_err(sync_error)?)
                .map_err(sync_error)?;
            expect_ok(
                session
                    .send(HttpRequest::from_proof(&proof))
                    .map_err(failed)?,
            )
        })?;
        let append = sign_in
            .append(entries, stamp().map_err(sync_error)?)
            .map_err(sync_error)?;
        let appended = expect_ok(session.send(append.request().clone()).map_err(failed)?)?;
        let verified = session
            .join(append.accept(&appended).map_err(sync_error)?, now_ms())
            .map_err(failed)?;
        crate::platform::files::private_dir(&self.dir)?;
        let installed = verified
            .install(
                &self.store_path(),
                Protection::Account(
                    AccountCredential {
                        secret_key: &secret_key,
                        password,
                    },
                    PROFILE,
                ),
                None,
            )
            .map_err(sync_error)
            .and_then(|store| {
                self.keep_secret_key(&secret_key.encode(account))?;
                self.save_profile(&Profile {
                    email: None,
                    server: Some(http.server.clone()),
                    created: None,
                })?;
                Ok(store)
            });
        match installed {
            Ok(store) => opening.finish_open(Open::new(store)?),
            Err(error) => {
                let _ = self.forget_device();
                Err(error)
            }
        }
    }

    pub fn sync_now(&self) -> AppResult<Option<Synced>> {
        self.with(|open| {
            if open.store.linked_server().is_none() {
                return Ok(None);
            }
            let live = self.live(open);
            sync(&mut open.store, live).map(Some)
        })
    }
}

#[test]
fn desktop_sync_preserves_the_account_gone_code() {
    let typed = session_error(
        "https://example.test",
        SessionError::Refused {
            status: 410,
            code: Some(obsidian_sync::SyncErrorCode::AccountGone),
        },
    );
    assert_eq!(typed, AppError::AccountGone);
    assert_eq!(
        serde_json::to_value(typed).unwrap(),
        serde_json::json!({"code": "account-gone"})
    );
    assert_ne!(
        session_error(
            "https://example.test",
            SessionError::Refused {
                status: 410,
                code: None,
            },
        ),
        AppError::AccountGone,
    );
}

#[test]
fn desktop_sync_preserves_the_account_blocked_code() {
    let typed = session_error(
        "https://example.test",
        SessionError::Refused {
            status: 403,
            code: Some(obsidian_sync::SyncErrorCode::AccountBlocked),
        },
    );
    assert_eq!(typed, AppError::AccountBlocked);
    assert_eq!(
        serde_json::to_value(typed).unwrap(),
        serde_json::json!({"code": "account-blocked"})
    );
    assert_ne!(
        session_error(
            "https://example.test",
            SessionError::Refused {
                status: 403,
                code: None,
            },
        ),
        AppError::AccountBlocked,
    );
    assert_eq!(
        AppError::from(obsidian_cli::error::CliError::AccountBlocked),
        AppError::AccountBlocked,
    );
}

#[cfg(test)]
pub mod tests {
    use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    #[cfg(unix)]
    use std::time::Duration;

    use obsidian_cli::net::auth;
    use obsidian_sync::session::{HttpRequest, HttpResponse, SessionError, Transport};
    use obsidian_vault::{MAX_REGISTRY_ENTRIES, SIGN_UP_RESERVED_ENTRIES, VaultError, VaultStore};

    use super::LiveTransport;
    use crate::error::AppError;
    use crate::vault::items::tests::add_login;
    use crate::vault::testing::{PASSWORD, Scratch, free_port};

    pub struct Server {
        child: Child,
        pub url: String,
        _scratch: Scratch,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn server() -> Option<Server> {
        server_with(&[])
    }

    pub fn server_with(extra: &[(&str, &str)]) -> Option<Server> {
        let Some(binary) = std::env::var_os("OBSIDIAN_TEST_SERVER_BIN") else {
            assert!(
                std::env::var_os("CI_ID").is_none(),
                "OBSIDIAN_TEST_SERVER_BIN is not set; the server round trips would skip in CI"
            );
            eprintln!("OBSIDIAN_TEST_SERVER_BIN is not set; the server round trip is not run");
            return None;
        };
        let scratch = Scratch::new("server");
        std::fs::create_dir_all(&scratch.session.dir).unwrap();
        let port = free_port();
        let url = format!("http://127.0.0.1:{port}");
        let mut command = Command::new(binary);
        command
            .env_clear()
            .env("OBSIDIAN_PUBLIC_URL", &url)
            .env("OBSIDIAN_LISTEN", format!("127.0.0.1:{port}"))
            .env("OBSIDIAN_DATA_DIR", &scratch.session.dir)
            .env("OBSIDIAN_SIGNUP_MODE", "open")
            .env("OBSIDIAN_LOG_LEVEL", "warn")
            .stdout(Stdio::null());
        for (name, value) in extra {
            command.env(name, value);
        }
        let child = command.spawn().unwrap();
        let started = std::time::Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                started.elapsed().as_secs() < 120,
                "obsidian-server did not start"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Some(Server {
            child,
            url,
            _scratch: scratch,
        })
    }

    struct MaintenanceFixture<'a> {
        http: &'a obsidian_cli::net::http::Http,
        statuses: std::collections::VecDeque<(u16, Vec<u8>)>,
        refused_write: Option<Vec<u8>>,
        pulls: usize,
        writes: usize,
    }

    impl Transport for MaintenanceFixture<'_> {
        fn send(&mut self, request: HttpRequest) -> Result<HttpResponse, SessionError> {
            use obsidian_sync::HttpMethod;

            if request.url.ends_with("/instance/maintenance") {
                let (status, body) = self.statuses.pop_front().unwrap();
                return Ok(HttpResponse { status, body });
            }
            if request.url.ends_with("/heads") {
                self.pulls += 1;
            }
            if request.method == HttpMethod::Post && request.url.ends_with("/commits") {
                self.writes += 1;
                if let Some(body) = self.refused_write.take() {
                    return Ok(HttpResponse { status: 503, body });
                }
            }
            self.http.send(request)
        }
    }

    #[test]
    fn maintenance_keeps_local_changes_and_checks_the_status_again_after_a_refused_write() {
        use super::{SyncPresentation, linked, sync_linked, unsynced};
        use obsidian_sync::session::Session as SyncSession;
        use obsidian_sync::{MaintenanceStatus, SyncErrorBody, SyncErrorCode, cbor::encode};

        let Some(server) = server() else {
            return;
        };
        let device = Scratch::new("maintenance");
        let session = &device.session;
        session
            .create_account(PASSWORD, Some(&server.url), None)
            .unwrap();
        session.confirm_kit(false).unwrap();
        add_login(session, "Local during maintenance");

        let banner = |enabled, banner: &str| {
            (
                200,
                encode(&MaintenanceStatus {
                    enabled,
                    banner: banner.to_owned(),
                }),
            )
        };
        let maintenance = SyncErrorBody {
            error: SyncErrorCode::Maintenance,
            head: None,
            retry_after: None,
        }
        .to_cbor()
        .unwrap();

        session.with(|open| {
            let store = &mut open.store;
            let (mut client, http) = linked(store)?;
            let mut wire = SyncSession::new(MaintenanceFixture {
                http: &http,
                statuses: [banner(true, "Operator notice")].into(),
                refused_write: None,
                pulls: 0,
                writes: 0,
            });
            let active = sync_linked(&mut wire, &mut client, store).unwrap();
            assert!(matches!(active, SyncPresentation::Maintenance { banner: Some(text) } if text == "Operator notice"));
            assert_eq!((wire.transport.pulls, wire.transport.writes), (1, 0));
            assert!(unsynced(store)? > 0);

            wire.transport.statuses = [banner(false, "Stale"), (503, b"unavailable".to_vec())].into();
            wire.transport.refused_write = Some(maintenance);
            let race = sync_linked(&mut wire, &mut client, store).unwrap();
            assert!(matches!(race, SyncPresentation::Maintenance { banner: None }));
            assert_eq!((wire.transport.pulls, wire.transport.writes), (3, 1));
            assert!(unsynced(store)? > 0);

            wire.transport.statuses = [banner(false, "")].into();
            wire.transport.refused_write = Some(b"unavailable".to_vec());
            assert!(matches!(
                sync_linked(&mut wire, &mut client, store),
                Err(SessionError::Refused { status: 503, code: None })
            ));
            assert!(unsynced(store)? > 0);

            wire.transport.statuses = [banner(false, "")].into();
            assert!(matches!(sync_linked(&mut wire, &mut client, store).unwrap(), SyncPresentation::Synced));
            assert_eq!(unsynced(store)?, 0);
            Ok(())
        }).unwrap();
    }

    struct Stalled {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }

    impl Transport for Stalled {
        fn send(&mut self, _: HttpRequest) -> Result<HttpResponse, SessionError> {
            self.entered.send(()).unwrap();
            let _ = self.release.recv();
            Ok(HttpResponse {
                status: 200,
                body: Vec::new(),
            })
        }
    }

    fn heads() -> HttpRequest {
        HttpRequest {
            method: obsidian_sync::HttpMethod::Get,
            url: "http://127.0.0.1:9/v1/heads".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn a_reply_that_arrives_after_a_lock_is_dropped_and_nothing_more_is_sent() {
        let device = Scratch::new("live-transport");
        let session = &device.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        let (entered, entries) = mpsc::channel();
        let (release, released) = mpsc::channel();
        release.send(()).unwrap();
        let (report, reports) = mpsc::channel();
        let (locked, held) = std::thread::scope(|scope| {
            let holder = scope.spawn(move || {
                session.with(|open| {
                    let mut transport = LiveTransport::new(
                        Stalled {
                            entered,
                            release: released,
                        },
                        session.live(open),
                    );
                    let before = transport.send(heads());
                    let during = transport.send(heads());
                    let after = transport.send(heads());
                    report.send((before, during, after)).unwrap();
                    Ok(())
                })
            });
            entries.recv().unwrap();
            entries.recv().unwrap();
            let locked = session.lock();
            drop(release);
            (locked, holder.join().unwrap())
        });
        assert!(locked);
        assert_eq!(held, Err(AppError::Locked));
        let (before, during, after) = reports.recv().unwrap();
        assert_eq!(before.map(|response| response.status), Ok(200));
        assert_eq!(during, Err(SessionError::Unreachable));
        assert_eq!(after, Err(SessionError::Unreachable));
        assert_eq!(entries.try_iter().count(), 0);
        assert!(!session.is_unlocked());
    }

    #[cfg(unix)]
    struct Paused<'a>(&'a Server);

    #[cfg(unix)]
    impl<'a> Paused<'a> {
        fn new(server: &'a Server) -> Self {
            signal(server, "-STOP");
            Self(server)
        }
    }

    #[cfg(unix)]
    impl Drop for Paused<'_> {
        fn drop(&mut self) {
            signal(self.0, "-CONT");
        }
    }

    #[cfg(unix)]
    fn signal(server: &Server, name: &str) {
        let status = Command::new("kill")
            .arg(name)
            .arg(server.child.id().to_string())
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_takes_effect_while_a_sync_waits_on_a_stalled_server() {
        let Some(server) = server() else {
            return;
        };
        let email = format!(
            "stall-{}@example.com",
            crate::vault::hex(obsidian_crypto::random_bytes::<16>().unwrap())
        );
        let device = Scratch::new("stalled");
        let session = &device.session;
        session
            .create_account(PASSWORD, Some(&server.url), Some(&email))
            .unwrap();
        session.confirm_kit(false).unwrap();
        add_login(session, "Example Travel");
        let (observed, synced) = std::thread::scope(|scope| {
            let paused = Paused::new(&server);
            let syncing = scope.spawn(|| session.sync_now());
            std::thread::sleep(Duration::from_millis(300));
            let (report, reports) = mpsc::channel();
            scope.spawn(move || {
                let locked = session.lock();
                let refused = session.snapshot().err();
                let _ = report.send((locked, session.is_unlocked(), refused));
            });
            let observed = reports.recv_timeout(Duration::from_secs(1)).ok();
            drop(paused);
            (observed, syncing.join().unwrap())
        });
        assert_eq!(observed, Some((true, false, Some(AppError::Locked))));
        assert_eq!(synced.err(), Some(AppError::Locked));
        assert!(!session.is_unlocked());
        session.unlock(PASSWORD, None).unwrap();
        assert_eq!(session.unsynced_changes(), Ok(Some(1)));
        assert_eq!(session.sync_now().unwrap().unwrap().items, 1);
        assert_eq!(session.unsynced_changes(), Ok(Some(0)));
    }

    fn refused_before_connecting(name: &str, prepare: impl FnOnce(&mut VaultStore)) -> AppError {
        use super::{AccountCredential, account_id, parse_secret_key, signup};

        let device = Scratch::new(name);
        let session = &device.session;
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        let account = account_id(&kit.account).unwrap();
        let secret_key = parse_secret_key(&kit.secret_key, account, true).unwrap();
        let credential = AccountCredential {
            secret_key: &secret_key,
            password: PASSWORD,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());

        let result = session.with(|open| {
            prepare(&mut open.store);
            let live = session.live(open);
            signup(
                &mut open.store,
                live,
                account,
                &url,
                None,
                false,
                credential,
            )
        });

        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        result.unwrap_err()
    }

    #[test]
    fn signup_does_not_connect_before_the_recovery_key_is_confirmed() {
        assert_eq!(
            refused_before_connecting("unconfirmed-signup", |_| {}),
            AppError::from(VaultError::RecoveryKeyUnconfirmed)
        );
    }

    #[test]
    fn signup_does_not_connect_a_vault_with_too_much_history() {
        let refused = refused_before_connecting("long-signup", |store| {
            store.confirm_recovery_key().unwrap();
            let held = store.sync_state().unwrap().registry_entries().len();
            let most = MAX_REGISTRY_ENTRIES - SIGN_UP_RESERVED_ENTRIES;
            for _ in 0..(most - held) / 2 + 1 {
                let passing = store.create_vault("Passing").unwrap();
                store.delete_vault(passing, false).unwrap();
            }
        });
        assert_eq!(refused, AppError::from(VaultError::TooMuchHistory));
    }

    fn forward(mut client: TcpStream, backend: &str, answered: impl FnOnce(&str)) {
        client.set_nonblocking(false).unwrap();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let mut upstream = TcpStream::connect(backend.trim_start_matches("http://")).unwrap();
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        upstream.write_all(request.as_bytes()).unwrap();
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim_end().is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
            if !name.eq_ignore_ascii_case("connection") {
                upstream.write_all(line.as_bytes()).unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        upstream.write_all(b"connection: close\r\n\r\n").unwrap();
        upstream.write_all(&body).unwrap();
        let mut response = Vec::new();
        upstream.read_to_end(&mut response).unwrap();
        answered(&request);
        client.write_all(&response).unwrap();
    }

    pub fn locked_after<T>(
        session: &crate::vault::Session,
        front: &TcpListener,
        backend: &str,
        answered: &str,
        work: impl FnOnce() -> T,
    ) -> (T, Option<Vec<String>>) {
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let proxy = scope.spawn(|| {
                let mut later: Option<Vec<String>> = None;
                while !done.load(Ordering::SeqCst) {
                    let Ok((client, _)) = front.accept() else {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    };
                    forward(client, backend, |request| match &mut later {
                        Some(later) => later.push(request.to_owned()),
                        None if request.starts_with(answered) => {
                            session.lock();
                            later = Some(Vec::new());
                        }
                        None => {}
                    });
                }
                later
            });
            let result = work();
            done.store(true, Ordering::SeqCst);
            (result, proxy.join().unwrap())
        })
    }

    #[test]
    fn a_lock_between_two_sign_up_or_sign_in_requests_sends_no_more() {
        use obsidian_vault::{Rotation, RotationPassword, RotationRecovery, VaultError};

        use super::{AccountCredential, account_id, parse_secret_key};

        let front = TcpListener::bind("127.0.0.1:0").unwrap();
        front.set_nonblocking(true).unwrap();
        let url = format!("http://{}", front.local_addr().unwrap());
        let Some(server) = server_with(&[("OBSIDIAN_PUBLIC_URL", &url)]) else {
            return;
        };
        let stopped = (Err(AppError::Locked), Some(Vec::new()));

        let first = Scratch::new("lock-sign-up");
        let session = &first.session;
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        for answered in [
            "POST /v1/auth/opaque/register/start",
            "POST /v1/auth/opaque/login/start",
        ] {
            let outcome = locked_after(session, &front, &server.url, answered, || {
                session.connect_server(&url, None, false, PASSWORD)
            });
            assert_eq!(outcome, stopped, "{answered}");
            session.unlock(PASSWORD, None).unwrap();
        }
        locked_after(session, &front, &server.url, "never", || {
            session.connect_server(&url, None, false, PASSWORD)
        })
        .0
        .unwrap();

        for answered in [
            "POST /v1/auth/opaque/login/start",
            "POST /v1/auth/opaque/login/finish",
            "GET /v1/registry",
            "POST /v1/registry",
        ] {
            let peer = Scratch::new("lock-sign-in");
            let outcome = locked_after(&peer.session, &front, &server.url, answered, || {
                peer.session
                    .sign_in(&url, &kit.account, PASSWORD, &kit.secret_key)
            });
            assert_eq!(outcome, stopped, "{answered}");
            assert!(!peer.session.store_path().exists(), "{answered}");
        }

        let stale = Scratch::new("stale-sign-up");
        let session = &stale.session;
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        let outcome = locked_after(
            session,
            &front,
            &server.url,
            "POST /v1/auth/opaque/register/finish",
            || session.connect_server(&url, None, false, PASSWORD),
        );
        assert_eq!(outcome, stopped);
        session.unlock(PASSWORD, None).unwrap();
        let account = account_id(&kit.account).unwrap();
        let secret_key = parse_secret_key(&kit.secret_key, account, true).unwrap();
        let recovery_key = obsidian_crypto::RecoveryKey::generate().unwrap();
        session
            .with(|open| {
                open.store.rotate_keys(Rotation {
                    recovery: RotationRecovery::Replace(&recovery_key),
                    device_key: None,
                    password: Some(RotationPassword::Account(AccountCredential {
                        secret_key: &secret_key,
                        password: PASSWORD,
                    })),
                })?;
                Ok(())
            })
            .unwrap();
        let (refused, _) = locked_after(session, &front, &server.url, "never", || {
            session.connect_server(&url, None, false, PASSWORD)
        });
        assert_eq!(refused, Err(AppError::from(VaultError::SignupKeyMismatch)));
        assert_eq!(session.status().server, None);
    }

    #[test]
    fn signing_in_to_an_address_nothing_listens_on_is_unreachable() {
        let port = free_port();
        let device = Scratch::new("unreachable");
        let account = obsidian_account::AccountId(obsidian_crypto::random_bytes::<16>().unwrap());
        let secret_key = obsidian_account::SecretKey::generate().unwrap();
        let result = device.session.sign_in(
            &format!("http://127.0.0.1:{port}"),
            &crate::vault::hex(account.0),
            PASSWORD,
            &secret_key.encode(account),
        );
        assert!(
            matches!(result, Err(crate::error::AppError::Unreachable(_))),
            "{result:?}"
        );
    }

    #[test]
    fn an_unreachable_server_keeps_its_own_error_code() {
        let error = crate::error::AppError::from(obsidian_cli::error::CliError::Unreachable(
            "cannot reach the server".to_owned(),
        ));
        assert!(matches!(error, crate::error::AppError::Unreachable(_)));
    }

    #[test]
    fn a_vault_limit_found_over_sync_keeps_its_own_error_code() {
        let error = SessionError::from(obsidian_vault::VaultError::VaultLimit);
        assert_eq!(
            super::session_error("https://example.com", error),
            AppError::VaultLimit
        );
    }

    #[test]
    fn a_second_device_signs_in_and_both_sync_items() {
        let Some(server) = server() else {
            return;
        };
        let email = format!(
            "demo-{}@example.com",
            crate::vault::hex(obsidian_crypto::random_bytes::<16>().unwrap())
        );
        let first = Scratch::new("first");
        let kit = first
            .session
            .create_account(PASSWORD, Some(&server.url), Some(&email))
            .unwrap();
        assert_eq!(first.session.status().server, None);
        first.session.confirm_kit(false).unwrap();
        assert_eq!(
            first.session.status().server.as_deref(),
            Some(server.url.as_str())
        );
        assert_eq!(
            first.session.create_vault("La\u{200b}b", None),
            Err(AppError::Invalid(
                "use at most 256 bytes and no hidden or control characters".to_owned()
            ))
        );
        add_login(&first.session, "Example Travel");
        assert_eq!(first.session.sync_now().unwrap().unwrap().items, 1);

        let second = Scratch::new("second");
        assert_eq!(
            second.session.sign_in(
                &server.url,
                &kit.account,
                "a wrong password entirely",
                &kit.secret_key
            ),
            Err(crate::error::AppError::Refused)
        );
        second
            .session
            .sign_in(&server.url, &kit.account, PASSWORD, &kit.secret_key)
            .unwrap();
        let titles: Vec<String> = second
            .session
            .snapshot()
            .unwrap()
            .items
            .into_iter()
            .map(|row| row.title)
            .collect();
        assert_eq!(titles, ["Example Travel"]);
        add_login(&second.session, "Example Forge");
        second.session.sync_now().unwrap();
        assert_eq!(first.session.sync_now().unwrap().unwrap().items, 2);
        second.session.lock();
        second.session.unlock(PASSWORD, None).unwrap();
    }

    #[test]
    fn a_second_device_signs_in_with_a_registry_of_two_pages() {
        let Some(server) = server() else {
            return;
        };
        let first = Scratch::new("long-first");
        let session = &first.session;
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        session
            .with(|open| {
                for _ in 0..125 {
                    let vault = open.store.create_vault("Passing")?;
                    open.store.delete_vault(vault, false)?;
                }
                Ok(())
            })
            .unwrap();
        session
            .connect_server(&server.url, None, false, PASSWORD)
            .unwrap();
        session
            .with(|open| {
                let (mut client, http) = super::linked(&open.store)?;
                let mut wire = obsidian_sync::session::Session::new(&http);
                while client.state().registry_entries().len() <= 256 {
                    let store = &mut open.store;
                    let vault = wire.create_vault(&mut client, store, "Passing").unwrap();
                    wire.delete_vault(&mut client, store, vault, false).unwrap();
                }
                Ok(())
            })
            .unwrap();

        let second = Scratch::new("long-second");
        second
            .session
            .sign_in(&server.url, &kit.account, PASSWORD, &kit.secret_key)
            .unwrap();
    }

    fn half_link(session: &crate::vault::Session, url: &str, email: &str, secret_key: &str) {
        use obsidian_cli::net::auth::Registration;
        use obsidian_vault::{AccountCredential, VaultStore};

        use super::{Client, RequestProof, ServerInfo, SyncSession, expect_ok, stamp};
        use crate::vault::account::parse_secret_key;

        let http = obsidian_cli::net::http::Http::new(url).unwrap();
        let account = VaultStore::account_id(&session.store_path())
            .unwrap()
            .unwrap();
        let secret_key = parse_secret_key(secret_key, account, true).unwrap();
        let credential = AccountCredential {
            secret_key: &secret_key,
            password: PASSWORD,
        };
        session
            .with(|open| {
                let live = session.live(open);
                let store = &mut open.store;
                let (root_key, epoch) = store.account_root_key(credential).unwrap();
                let recovery = store.recovery_target().unwrap();
                auth::register(
                    &http,
                    &Registration {
                        email: Some(email),
                        account,
                        epoch,
                        root_key: &root_key,
                        recovery,
                    },
                    &secret_key,
                    PASSWORD,
                )
                .unwrap();
                let login = auth::login(&http, account, &secret_key, PASSWORD).unwrap();
                let info =
                    ServerInfo::from_cbor(&expect_ok(http.get("/v1/info").unwrap()).unwrap())
                        .unwrap();
                let mut client =
                    Client::turn_on_sync(store, &http.server, info.receipt_key).unwrap();
                let (owner_key, owner_device) = auth::enrol(&http, &login).unwrap();
                SyncSession::new(LiveTransport::new(&http, live))
                    .register(&mut client, store, |request| {
                        let stamp = stamp()?;
                        Ok(RequestProof::sign(
                            &owner_key,
                            request.method,
                            &request.url,
                            stamp.now_secs,
                            stamp.jti,
                            &request.body,
                            obsidian_vault::AccountId(account.0),
                            obsidian_vault::DeviceId(owner_device),
                        )?
                        .to_header())
                    })
                    .unwrap();
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn a_link_interrupted_after_registration_is_finished_by_the_next_connect() {
        let Some(server) = server() else {
            return;
        };
        let email = format!(
            "half-{}@example.com",
            crate::vault::hex(obsidian_crypto::random_bytes::<16>().unwrap())
        );
        let device = Scratch::new("half-link");
        let session = &device.session;
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        let (account, secret_key) = (kit.account.clone(), kit.secret_key.clone());
        drop(kit);
        session.confirm_kit(false).unwrap();
        add_login(session, "Example Travel");
        half_link(session, &server.url, &email, &secret_key);
        assert_eq!(session.status().server, None);
        session
            .connect_server(&server.url, Some(&email), false, PASSWORD)
            .unwrap();
        assert_eq!(
            session.status().server.as_deref(),
            Some(server.url.as_str())
        );
        assert_eq!(session.unsynced_changes(), Ok(Some(0)));
        assert_eq!(session.sync_now().unwrap().unwrap().items, 1);

        let second = Scratch::new("half-link-second");
        second
            .session
            .sign_in(&server.url, &account, PASSWORD, &secret_key)
            .unwrap();
        let titles: Vec<String> = second
            .session
            .snapshot()
            .unwrap()
            .items
            .into_iter()
            .map(|row| row.title)
            .collect();
        assert_eq!(titles, ["Example Travel"]);
    }

    #[test]
    fn a_vault_being_linked_to_one_server_is_not_linked_to_another() {
        let Some(server) = server() else {
            return;
        };
        let email = format!(
            "other-{}@example.com",
            crate::vault::hex(obsidian_crypto::random_bytes::<16>().unwrap())
        );
        let device = Scratch::new("half-link-other");
        let session = &device.session;
        let kit = session.create_account(PASSWORD, None, None).unwrap();
        let secret_key = kit.secret_key.clone();
        drop(kit);
        session.confirm_kit(false).unwrap();
        half_link(session, &server.url, &email, &secret_key);
        let refused = session.connect_server("https://other.example.org", None, false, PASSWORD);
        assert_eq!(
            refused,
            Err(AppError::Invalid(format!(
                "this vault is already being linked to {}",
                server.url
            )))
        );
    }

    #[test]
    fn a_local_vault_connects_later_and_signs_out_with_its_unsynced_count() {
        let Some(server) = server() else {
            return;
        };
        let email = format!(
            "local-{}@example.com",
            crate::vault::hex(obsidian_crypto::random_bytes::<16>().unwrap())
        );
        let local = Scratch::new("connect");
        let session = &local.session;
        session.create_account(PASSWORD, None, None).unwrap();
        session.confirm_kit(false).unwrap();
        add_login(session, "Example Travel");
        assert_eq!(
            session.connect_server(
                &server.url,
                Some(&email),
                false,
                "a wrong password entirely"
            ),
            Err(crate::error::AppError::WrongPassword)
        );
        assert_eq!(session.status().server, None);
        session
            .connect_server(&server.url, Some(&email), false, PASSWORD)
            .unwrap();
        assert_eq!(
            session.status().server.as_deref(),
            Some(server.url.as_str())
        );
        assert_eq!(session.unsynced_changes(), Ok(Some(0)));
        add_login(session, "Example Forge");
        assert_eq!(session.unsynced_changes(), Ok(Some(1)));
        session.sync_now().unwrap();
        assert_eq!(session.unsynced_changes(), Ok(Some(0)));
        session.lock();
        assert_eq!(session.unsynced_changes(), Ok(None));
        session.sign_out().unwrap();
        assert!(!session.status().exists);
        assert!(!session.secret_key_path().exists());
        assert_eq!(session.status().server, None);
    }
}
