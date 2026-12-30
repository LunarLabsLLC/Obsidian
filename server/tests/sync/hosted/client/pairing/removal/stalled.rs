use obsidian_sync::auth::{KeyChangeRequest, MAX_KEY_CHANGE_REQUEST_LEN};
use obsidian_sync::cbor::decode_canonical;
use obsidian_sync::{
    MAX_COMMIT_REQUEST_LEN, PROOF_CLOCK_WINDOW_SECS, SyncErrorBody, SyncErrorCode,
    latest_landing_secs,
};

use crate::common::PROXY;
use axum::body::Bytes;
use axum::extract::connect_info::MockConnectInfo;
use http_body_util::Full;
use obsidian_server::{AppState, router};

use super::*;

const COMMITS: &str = "/commits";
const SAVED: &str = "SELECT (SELECT COUNT(*) FROM audit_log), \
    (SELECT COUNT(*) FROM sync_registry_entries), \
    (SELECT COUNT(*) FROM sync_commits), \
    (SELECT COUNT(*) FROM sync_records), \
    (SELECT COALESCE(MAX(epoch), 0) FROM sync_epochs), \
    (SELECT CAST(SUM(head_seq) AS BIGINT) FROM sync_vaults), \
    (SELECT CAST(SUM(used_bytes) AS BIGINT) FROM sync_accounts), \
    opaque_record FROM accounts";
const BLOCKED: &str = "SELECT COUNT(*) FROM pg_locks \
    WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid))";

type Saved = (i64, i64, i64, i64, i64, i64, i64, Vec<u8>);

#[derive(Debug, Clone, Copy)]
enum WaitsFor {
    Upload,
    Ledger,
    Rows(&'static str),
}

async fn saved(db: &AnyPool) -> Saved {
    sqlx::query_as(SAVED).fetch_one(db).await.unwrap()
}

struct StalledServer {
    rt: Runtime,
    state: AppState,
    first: AppState,
}

impl StalledServer {
    fn beside(place: &Place) -> Arc<Self> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let state = rt.block_on(AppState::open(&place.h.server.config));
        Arc::new(Self {
            rt,
            state: state.unwrap(),
            first: place.h.server.state.clone(),
        })
    }

    fn send(&self, request: SyncRequest, (waits, secs): (WaitsFor, u64)) -> (SyncResponse, bool) {
        let path = request.url.strip_prefix(&self.state.public_url).unwrap();
        let proof = request.proof.unwrap();
        let signed = RequestProof::from_header(&proof).unwrap().iat();
        let request = HttpRequest {
            method: HttpMethod::Post,
            url: format!("{PUBLIC_URL}{path}"),
            headers: vec![
                ("content-type", "application/cbor".to_owned()),
                ("obsidian-proof", proof),
            ],
            body: request.body,
        };
        self.rt.block_on(async {
            let state = &self.state;
            let db = &state.db;
            let before = saved(db).await;
            let login = decode_canonical(&request.body, MAX_KEY_CHANGE_REQUEST_LEN)
                .ok()
                .map(|change: KeyChangeRequest| change.credential.login.into_array());
            if let Some(login) = login {
                state.credential_changes.insert(login, (), &[]).unwrap();
            }
            let mut held = db.begin().await.unwrap();
            let mut ledger = None;
            let (upload, uploaded) = tokio::sync::oneshot::channel();
            let upload = matches!(waits, WaitsFor::Upload).then_some(upload);
            let (received, reached) = tokio::sync::oneshot::channel();
            match waits {
                WaitsFor::Upload => {}
                WaitsFor::Ledger => ledger = Some(state.ledger.lock().await),
                WaitsFor::Rows(rows) => {
                    sqlx::query(rows).execute(&mut *held).await.unwrap();
                }
            }
            let body = Full::new(Bytes::from(request.body.clone())).with_trailers(async move {
                received.send(()).unwrap();
                let _: Result<(), _> = uploaded.await;
                None
            });
            let http = over_http(&request, Body::new(body)).unwrap();
            let app = router(state.clone()).layer(MockConnectInfo(PROXY));

            let (frozen, thawed) = std::sync::mpsc::channel::<()>();
            tokio::task::spawn_blocking(move || thawed.recv());
            tokio::time::pause();
            let since_signed = now_secs() - signed;
            let answer = tokio::spawn(app.oneshot(http));
            reached.await.unwrap();
            while ledger.take().is_some() {
                ledger = state.ledger.try_lock().ok();
                if ledger.is_some() {
                    assert!(!answer.is_finished());
                    let pause = || std::thread::sleep(Duration::from_millis(5));
                    tokio::task::spawn_blocking(pause).await.unwrap();
                }
            }
            if matches!(waits, WaitsFor::Rows(_)) {
                let blocked = || sqlx::query_scalar::<_, i64>(BLOCKED);
                while blocked().fetch_one(&mut *held).await.unwrap() == 0 {
                    assert!(!answer.is_finished());
                }
            }
            drop(upload);
            tokio::time::advance(Duration::from_secs(secs - since_signed)).await;
            held.rollback().await.unwrap();
            let answer = answer.await.unwrap().unwrap();
            tokio::time::resume();
            drop(frozen);

            let answer = SyncResponse {
                status: answer.status().as_u16(),
                body: answer
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            };
            let started = "SELECT COUNT(*) FROM pending_auth WHERE kind = 'credential-change'";
            let started: i64 = sqlx::query_scalar(started).fetch_one(db).await.unwrap();
            assert_eq!(started, 0, "the login is used up");
            if let Some(login) = login {
                assert_eq!(state.credential_changes.take(&login), None);
                self.first.credential_changes.take(&login).unwrap();
            }
            (answer, saved(db).await == before)
        })
    }
}

impl Place {
    fn stalls_at(
        &self,
        server: &Arc<StalledServer>,
        step: &'static str,
        stall: (WaitsFor, u64),
    ) -> Arc<dyn SyncTransport> {
        let server = Arc::clone(server);
        let mut armed = true;
        self.between(move |wire, request| {
            let hit = matches!(request.method, SyncMethod::Post)
                && path(wire, &request).ends_with(step)
                && std::mem::take(&mut armed);
            if !hit {
                return wire.send(request);
            }
            let (answer, unchanged) = server.send(request, stall);
            assert_eq!(answer.status == 503, unchanged, "{step} {stall:?}");
            if unchanged {
                let body = SyncErrorBody::from_cbor(&answer.body).unwrap();
                assert_eq!(body.error, SyncErrorCode::Other("busy".to_owned()));
            }
            Ok(answer)
        })
    }
}

fn stalls(place: &Place, largest_body: usize, rows: &'static str) -> Vec<((WaitsFor, u64), bool)> {
    let longest = latest_landing_secs(largest_body) - PROOF_CLOCK_WINDOW_SECS;
    let mut stalls = Vec::new();
    for waits in [WaitsFor::Upload, WaitsFor::Ledger] {
        stalls.extend([((waits, longest - 30), false), ((waits, longest + 1), true)]);
    }
    if place.h.server.config.database_url.starts_with("postgres") {
        stalls.push(((WaitsFor::Rows(rows), longest + 1), true));
    }
    stalls
}

#[test]
fn a_push_that_waited_too_long_is_not_saved() {
    everywhere(|place| {
        let server = StalledServer::beside(place);
        let rows = "SELECT id FROM sync_accounts FOR NO KEY UPDATE";
        for (n, (stall, late)) in stalls(place, MAX_COMMIT_REQUEST_LEN, rows)
            .into_iter()
            .enumerate()
        {
            let title = format!("item {n}");
            let vault_id = place.phone.vault_ids().remove(0);
            let login = LoginInput {
                vault_id,
                item_id: None,
                title: title.clone(),
                username: String::new(),
                password: None,
                website: String::new(),
                note: String::new(),
                opened: None,
            };
            place.phone.store.save_login(login).unwrap();
            let synced = place
                .phone
                .store
                .sync_now(place.stalls_at(&server, COMMITS, stall));
            assert_eq!(synced.is_err(), late, "{stall:?} {synced:?}");
            assert!(place.titles(&place.phone).contains(&title));
            let other = place.fresh_sign_in().unwrap();
            assert!(place.titles(&other).contains(&title), "{stall:?}");
        }
    });
}

fn a_late_key_change_is_not_saved(older: bool, rows: &'static str) {
    on(older, |place| {
        let server = StalledServer::beside(place);
        for (stall, late) in stalls(place, MAX_KEY_CHANGE_REQUEST_LEN, rows) {
            let changed = place.change_keys_over(place.stalls_at(&server, new_keys(older), stall));
            assert_eq!(changed.is_err(), late, "{stall:?} {changed:?}");
            let unconfirmed = late && place.hosted;
            assert_eq!(place.change_keys().is_err(), unconfirmed, "{stall:?}");
            if unconfirmed {
                place.change_keys().unwrap();
            }
            place.fresh_sign_in().unwrap();
        }
    });
}

#[test]
fn a_key_change_that_waited_too_long_is_not_saved() {
    a_late_key_change_is_not_saved(true, "SELECT id FROM sync_accounts FOR NO KEY UPDATE");
}

#[test]
fn a_key_change_with_the_credential_that_waited_too_long_is_not_saved() {
    a_late_key_change_is_not_saved(false, "SELECT id FROM accounts FOR NO KEY UPDATE");
}
