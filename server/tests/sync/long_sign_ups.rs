use std::pin::pin;
use std::sync::Arc;
use std::sync::mpsc::channel;
use std::task::{Context, Poll, Waker};

use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue};
use obsidian_account::AccountId;
use obsidian_server::auth::proof::Principal;
use obsidian_server::sync::account::create;
use obsidian_server::sync::cache::RegistryCache;
use obsidian_server::sync::error::SyncFailure;
use obsidian_sync::{AccountCreateRequest, MAX_REGISTRY_BATCH_ENTRIES};
use tokio::sync::OwnedSemaphorePermit;

use super::*;

const HELD: u8 = 8;

fn entries() -> Vec<Vec<u8>> {
    vec![vec![7; 16]; MAX_REGISTRY_BATCH_ENTRIES + 1]
}

fn once<F: Future>(check: std::pin::Pin<&mut F>) -> Poll<F::Output> {
    check.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn a_long_sign_up_is_not_checked_on_a_worker_thread() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let (release, held) = channel::<()>();
        let only_thread = tokio::task::spawn_blocking(move || held.recv());
        let cache = RegistryCache::new();
        let mut check = pin!(cache.register(AccountId([0; 16]), entries().into()));
        assert!(once(check.as_mut()).is_pending());
        release.send(()).unwrap();
        only_thread.await.unwrap().unwrap();
        assert_eq!(check.await.err(), Some(SyncFailure::invalid()));
    });
}

#[tokio::test]
async fn a_long_sign_up_is_refused_at_once_when_too_many_wait() {
    let cache = RegistryCache::new();
    let _turn = cache.long_sign_ups.clone().try_acquire_owned().unwrap();
    let entries: Arc<[Vec<u8>]> = entries().into();
    let sign_up = |owner| Box::pin(cache.register(AccountId([owner; 16]), entries.clone()));
    let refused = |owner| match once(sign_up(owner).as_mut()) {
        Poll::Ready(checked) => checked.err() == Some(SyncFailure::busy()),
        Poll::Pending => false,
    };
    let mut waiting = Vec::new();
    for owner in 0..HELD {
        let mut one = sign_up(owner);
        assert!(once(one.as_mut()).is_pending());
        waiting.push(one);
        assert!(refused(owner));
    }
    assert!(refused(HELD));
    waiting.pop();
    assert!(!refused(HELD));
}

struct Upload {
    body: Vec<u8>,
    _turn: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Upload {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

#[test]
fn a_waiting_sign_up_no_longer_holds_its_upload() {
    let h = Harness::sqlite();
    let owner = h.owner();
    let body = AccountCreateRequest {
        entries: entries(),
        invite: None,
        restored_vault_keyring: true,
    }
    .to_cbor()
    .unwrap();
    let turns = &h.server.state.registry_cache.long_sign_ups;
    let turn = turns.clone().try_acquire_owned().unwrap();
    let principal = Principal {
        account: owner.account.id,
        device: owner.device,
    };
    let answer = h.rt.block_on(create(
        State(h.server.state.clone()),
        Extension(principal),
        HeaderMap::from_iter([(CONTENT_TYPE, HeaderValue::from_static("application/cbor"))]),
        Bytes::from_owner(Upload { body, _turn: turn }),
    ));
    assert_eq!(answer.err(), Some(SyncFailure::invalid()));
}
