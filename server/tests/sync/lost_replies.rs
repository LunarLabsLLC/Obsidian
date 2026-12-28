use super::*;

const LOST: u16 = 504;

fn lose_push_replies() -> Tamper<'static> {
    Box::new(|request, response| {
        let commits = request
            .url
            .strip_prefix(PUBLIC_URL)
            .is_some_and(|path| path.ends_with("/commits"));
        if request.method == HttpMethod::Post && commits && matches!(response.status, 200 | 201) {
            return HttpResponse {
                status: LOST,
                body: Vec::new(),
            };
        }
        response
    })
}

pub fn push_without_reply(session: &mut Session<Wire<'_>>, device: &mut Device) {
    session.transport.tamper = Some(lose_push_replies());
    assert_eq!(
        sync(session, device),
        Err(SessionError::Refused {
            status: LOST,
            code: None
        })
    );
    session.transport.tamper = None;
    device.client = Client::open(&device.store).unwrap();
}

fn titled(device: &Device, title: &str) -> usize {
    snapshot(device)
        .0
        .iter()
        .filter(|(_, named)| named == title)
        .count()
}

fn assert_sent(device: &Device) {
    let local = device.store.sync_state().unwrap();
    assert_eq!(
        local.vault_head(device.vault),
        device.client.state().vault_head(device.vault)
    );
}

fn assert_converged(a: &Device, b: &Device, seq: u64, titles: &[&str]) {
    assert_eq!(snapshot(a), snapshot(b));
    assert_eq!((head(a).0, head(a).1), (head(b).0, head(b).1));
    assert_eq!(head(a).0, seq);
    for title in titles {
        assert_eq!(titled(a, title), 1, "{title}");
    }
}

fn synced_pair(h: &Harness) -> (Session<Wire<'_>>, Device, Device, u64) {
    let (mut session, mut a, mut b) = two_devices(h);
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    let start = head(&a).0;
    assert_eq!(head(&b).0, start);
    (session, a, b, start)
}

#[test]
fn a_landed_push_without_reply_survives_a_peer_commit_on_top() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, start) = synced_pair(&h);
    add_entry(&mut a, "landed", "JBSWY3DPEHPK3PXP");
    push_without_reply(&mut session, &mut a);
    sync(&mut session, &mut b).unwrap();
    assert_eq!(titled(&b, "landed"), 1);
    add_entry(&mut b, "peer", "KRSXG5CTMVRXEZLU");
    sync(&mut session, &mut b).unwrap();

    sync(&mut session, &mut a).unwrap();
    assert_sent(&a);
    sync(&mut session, &mut b).unwrap();
    assert_converged(&a, &b, start + 2, &["landed", "peer"]);
}

#[test]
fn a_landed_push_without_reply_then_a_local_change_lands_both_once() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, start) = synced_pair(&h);
    add_entry(&mut a, "landed", "JBSWY3DPEHPK3PXP");
    push_without_reply(&mut session, &mut a);
    add_entry(&mut a, "later", "KRSXG5CTMVRXEZLU");

    sync(&mut session, &mut a).unwrap();
    assert_sent(&a);
    sync(&mut session, &mut b).unwrap();
    assert_converged(&a, &b, start + 2, &["landed", "later"]);
}

#[test]
fn a_landed_push_without_reply_then_a_local_change_and_a_peer_commit_merge() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, start) = synced_pair(&h);
    add_entry(&mut a, "landed", "JBSWY3DPEHPK3PXP");
    push_without_reply(&mut session, &mut a);
    add_entry(&mut a, "later", "MFRGGZDFMZTWQ2LK");
    sync(&mut session, &mut b).unwrap();
    add_entry(&mut b, "peer", "KRSXG5CTMVRXEZLU");
    sync(&mut session, &mut b).unwrap();

    sync(&mut session, &mut a).unwrap();
    assert_sent(&a);
    sync(&mut session, &mut b).unwrap();
    assert_converged(&a, &b, start + 3, &["landed", "later", "peer"]);
}

#[test]
fn a_push_that_never_reached_the_server_is_rebased_onto_a_peer_commit() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, start) = synced_pair(&h);
    add_entry(&mut a, "unsent", "JBSWY3DPEHPK3PXP");
    let local = a.store.sync_state().unwrap();
    let signer = a.store.sync_signer().unwrap();
    drop(
        a.client
            .push_vault(&signer, &local, a.vault, stamp())
            .unwrap(),
    );
    add_entry(&mut b, "peer", "KRSXG5CTMVRXEZLU");
    sync(&mut session, &mut b).unwrap();

    session.transport.log.clear();
    sync(&mut session, &mut a).unwrap();
    assert!(
        session
            .transport
            .log
            .iter()
            .any(|(call, status)| call.starts_with("POST") && *status == 200),
        "{:?}",
        session.transport.log
    );
    assert_sent(&a);
    sync(&mut session, &mut b).unwrap();
    assert_converged(&a, &b, start + 2, &["unsent", "peer"]);
}

fn signed_heads(
    key: SigningKey,
    a: &Device,
    claimed: impl Fn(VaultHead) -> VaultHead + 'static,
) -> Tamper<'static> {
    let (account, device, vault) = (
        a.client.state().account(),
        a.client.state().device(),
        a.vault,
    );
    Box::new(move |request, response| {
        if !is(request, HttpMethod::Get, "/v1/heads") {
            return response;
        }
        let honest = HeadsResponse::from_cbor(&response.body).unwrap();
        let shown = claimed(
            honest
                .vaults
                .iter()
                .find(|head| head.vault == vault)
                .cloned()
                .unwrap(),
        );
        let receipt = ServerReceipt::sign(
            &key,
            PUBLIC_URL,
            account,
            device,
            proof_jti(request),
            now_ms() + 1000,
            (honest.registry.seq, honest.registry.hash),
            vec![ReceiptVault {
                vault,
                seq: shown.seq,
                hash: shown.hash,
                counter: shown.counter,
            }],
        )
        .unwrap();
        HttpResponse {
            status: 200,
            body: HeadsResponse {
                registry: honest.registry,
                vaults: vec![shown],
                receipt: receipt.to_cbor(),
            }
            .to_cbor()
            .unwrap(),
        }
    })
}

#[test]
fn an_older_head_with_the_landed_counter_is_still_refused() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, _) = synced_pair(&h);
    let old = head(&a);
    add_entry(&mut a, "landed", "JBSWY3DPEHPK3PXP");
    push_without_reply(&mut session, &mut a);
    add_entry(&mut b, "peer", "KRSXG5CTMVRXEZLU");
    sync(&mut session, &mut b).unwrap();

    session.transport.tamper = Some(signed_heads(h.receipt_key(), &a, move |honest| VaultHead {
        seq: old.0,
        hash: old.1,
        ..honest
    }));
    assert_eq!(
        sync(&mut session, &mut a),
        Err(SessionError::Sync(SyncError::Counter(
            obsidian_vault::CounterDrift::RolledBack
        )))
    );
    assert_eq!(head(&a), old);
    session.transport.tamper = None;
    sync(&mut session, &mut a).unwrap();
    sync(&mut session, &mut b).unwrap();
    assert_eq!(snapshot(&a), snapshot(&b));
}

#[test]
fn a_chain_that_omits_the_landed_commit_is_refused() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, _) = synced_pair(&h);
    let old = head(&a);
    add_entry(&mut a, "landed", "JBSWY3DPEHPK3PXP");
    push_without_reply(&mut session, &mut a);
    add_entry(&mut b, "peer", "KRSXG5CTMVRXEZLU");
    sync(&mut session, &mut b).unwrap();

    session.transport.tamper = Some(tamper_commits(|read| {
        assert_eq!(read.commits.len(), 2);
        read.commits.remove(0);
    }));
    assert_eq!(
        sync(&mut session, &mut a),
        Err(SessionError::Sync(SyncError::Vault(VaultError::Tampered)))
    );
    assert_eq!(head(&a), old);
    session.transport.tamper = None;
    sync(&mut session, &mut a).unwrap();
}

#[test]
fn another_commit_signed_with_the_landed_counter_is_refused_as_a_fork() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b, _) = synced_pair(&h);
    let copy = Dir(temp_dir());
    for file in std::fs::read_dir(&a._dir.0).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), copy.0.join(file.file_name())).unwrap();
    }
    add_entry(&mut a, "landed", "JBSWY3DPEHPK3PXP");
    push_without_reply(&mut session, &mut a);
    add_entry(&mut b, "peer", "KRSXG5CTMVRXEZLU");
    sync(&mut session, &mut b).unwrap();

    let store =
        VaultStore::unlock(&copy.0.join("vault.sqlite"), Unlock::Account(credential())).unwrap();
    let mut clone = Device {
        client: Client::open(&store).unwrap(),
        vault: store.personal_vault(),
        store,
        _dir: copy,
    };
    let old = head(&clone);
    add_entry(&mut clone, "equivocated", "MFRGGZDFMZTWQ2LK");
    assert_eq!(
        sync(&mut session, &mut clone),
        Err(SessionError::Sync(SyncError::Vault(VaultError::Fork)))
    );
    assert_eq!(head(&clone), old);
}
