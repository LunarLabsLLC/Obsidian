use obsidian_crypto::{Argon2Profile, SigningKey, SymmetricKey, random_bytes};
use obsidian_keys::EmergencyGrantId;
use obsidian_sync::emergency;
use obsidian_sync::{
    AccountCreateRequest, AccountCreateResponse, Client, CommitWriteRequest, CommitWriteResponse,
    CommitsReadResponse, CounterDrift, HeadRef, HeadsResponse, HttpMethod, MAX_RECORDS_PER_VAULT,
    PushOutcome, ReceiptVault, RegistryResponse, RequestProof, RequestStamp, ServerReceipt,
    SnapshotPageResponse, SyncError, SyncErrorBody, VaultHead, WireRecordState, buffer_history,
    ensure_history_span, ensure_snapshot_capacity,
};
use obsidian_vault::{Protection, Unlock, VaultError, VaultId, VaultStore};
use std::collections::BTreeMap;
use std::path::PathBuf;

const SERVER: &str = "https://sync.example.com/obsidian";

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Server {
    key: SigningKey,
    next: u8,
}

impl Server {
    fn stamp(&mut self) -> RequestStamp {
        self.next += 1;
        RequestStamp {
            now_secs: 100,
            jti: [self.next; 16],
        }
    }

    fn receipt(
        &self,
        client: &Client,
        registry: (u64, obsidian_sync::Hash),
        vaults: Vec<ReceiptVault>,
    ) -> ServerReceipt {
        self.receipt_at(client, registry, vaults, 100_000 + u64::from(self.next))
    }

    fn receipt_at(
        &self,
        client: &Client,
        registry: (u64, obsidian_sync::Hash),
        vaults: Vec<ReceiptVault>,
        time: u64,
    ) -> ServerReceipt {
        ServerReceipt::sign(
            &self.key,
            SERVER,
            client.state().account(),
            client.state().device(),
            [self.next; 16],
            time,
            registry,
            vaults,
        )
        .unwrap()
    }

    fn heads(
        &self,
        client: &Client,
        registry: (u64, obsidian_sync::Hash),
        vaults: Vec<ReceiptVault>,
    ) -> Vec<u8> {
        self.heads_at(client, registry, vaults, 100_000 + u64::from(self.next))
    }

    fn heads_at(
        &self,
        client: &Client,
        registry: (u64, obsidian_sync::Hash),
        vaults: Vec<ReceiptVault>,
        time: u64,
    ) -> Vec<u8> {
        let receipt = self.receipt_at(client, registry, vaults, time);
        HeadsResponse {
            registry: HeadRef {
                seq: registry.0,
                hash: registry.1,
            },
            vaults: receipt
                .vaults
                .iter()
                .map(|head| VaultHead {
                    vault: head.vault,
                    seq: head.seq,
                    hash: head.hash,
                    counter: head.counter,
                })
                .collect(),
            receipt: receipt.to_cbor(),
        }
        .to_cbor()
        .unwrap()
    }
}

fn head(client: &Client, vault: VaultId) -> ReceiptVault {
    let (seq, hash, counter) = client.state().vault_head(vault).unwrap();
    ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    }
}

fn fixture() -> (Fixture, VaultStore, Client, Server, VaultId) {
    fixture_with(|_| {})
}

fn fixture_with(
    prepare: impl FnOnce(&mut VaultStore),
) -> (Fixture, VaultStore, Client, Server, VaultId) {
    let fixture = Fixture(std::env::temp_dir().join(format!(
        "obsidian-client-{}",
        hex::encode(random_bytes::<16>().unwrap()),
    )));
    let mut store = VaultStore::create(
        &fixture.0.join("vault.sqlite"),
        Protection::Password(b"correct horse battery", Argon2Profile::Constrained),
    )
    .unwrap();
    let vault = store.personal_vault();
    store.create_folder(vault, "Local", None).unwrap();
    prepare(&mut store);
    let mut server = Server {
        key: SigningKey::from_seed(SymmetricKey::from_bytes([0x72; 32])),
        next: 0,
    };
    let mut client = Client::turn_on_sync(&mut store, SERVER, server.key.verifying_key()).unwrap();
    let registry = client.state().registry_head();
    let request = client.register(Some(vec![42]), server.stamp()).unwrap();
    assert_eq!(request.url(), format!("{SERVER}/v1/accounts"));
    assert_eq!(request.method(), HttpMethod::Post);
    assert!(request.proof().is_none());
    let upload = AccountCreateRequest::from_cbor(request.body()).unwrap();
    assert_eq!(upload.entries, client.state().registry_entries());
    assert_eq!(upload.invite, Some(vec![42]));
    let response = AccountCreateResponse {
        receipt: server.receipt(&client, registry, vec![]).to_cbor(),
    };
    client
        .accept_registration(&mut store, &request, &response.to_cbor().unwrap())
        .unwrap();
    let push = client
        .push_vault(
            &store.sync_signer().unwrap(),
            &store.sync_state().unwrap(),
            vault,
            server.stamp(),
        )
        .unwrap();
    let proof = RequestProof::from_header(push.request().unwrap().proof().unwrap()).unwrap();
    assert_eq!(proof.htu(), push.request().unwrap().url());
    assert_eq!(
        proof.ath(),
        &obsidian_crypto::sha256(push.request().unwrap().body())
    );
    assert_eq!(
        CommitWriteRequest::from_cbor(push.request().unwrap().body())
            .unwrap()
            .records
            .len(),
        1
    );
    let response = CommitWriteResponse {
        receipt: server
            .receipt(&client, registry, vec![head(&client, vault)])
            .to_cbor(),
    };
    assert_eq!(
        client.accept_push(&mut store, push, 201, &response.to_cbor().unwrap()),
        Ok(PushOutcome::Accepted)
    );
    (fixture, store, client, server, vault)
}

#[test]
fn rollback_fork_hidden_vault_and_counter_drift_preserve_accepted_state() {
    let (_dir, store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let time = client.last_synced(vault);
    for (heads, error) in [
        (
            vec![ReceiptVault {
                seq: previous.seq - 1,
                ..previous
            }],
            SyncError::Vault(VaultError::Rollback),
        ),
        (
            vec![ReceiptVault {
                hash: [0x81; 32],
                ..previous
            }],
            SyncError::Fork,
        ),
        (vec![], SyncError::MissingVault),
        (
            vec![ReceiptVault {
                counter: previous.counter - 1,
                ..previous
            }],
            SyncError::Counter(CounterDrift::Disputed),
        ),
        (
            vec![ReceiptVault {
                counter: previous.counter + 1,
                ..previous
            }],
            SyncError::Counter(CounterDrift::RolledBack),
        ),
    ] {
        let request = client
            .heads(&store.sync_signer().unwrap(), server.stamp())
            .unwrap();
        let response = server.heads(&client, registry, heads);
        assert_eq!(
            client.begin_pull(&store, &request, &response).err(),
            Some(error)
        );
        assert_eq!(head(&client, vault), previous);
        assert_eq!(client.last_synced(vault), time);
    }
}

#[test]
fn a_push_receipt_that_lists_an_unknown_vault_is_refused() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    store.rename_vault(vault, "Renamed").unwrap();
    let local = store.sync_state().unwrap();
    let signer = store.sync_signer().unwrap();
    let push = client
        .push_vault(&signer, &local, vault, server.stamp())
        .unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let pushed = ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    };
    let unknown = ReceiptVault {
        vault: VaultId([0xff; 16]),
        ..pushed
    };
    let registry = client.state().registry_head();
    let receipt = server.receipt(&client, registry, vec![pushed, unknown]);
    let response = CommitWriteResponse {
        receipt: receipt.to_cbor(),
    };
    assert_eq!(
        client.accept_push(&mut store, push, 200, &response.to_cbor().unwrap()),
        Err(SyncError::MissingVault)
    );
    assert_eq!(head(&client, vault), previous);
}

#[test]
fn a_receipt_replay_fails_and_unchanged_heads_keep_last_synced() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = client.last_synced(vault);
    let registry = client.state().registry_head();
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let response = server.heads(&client, registry, vec![head(&client, vault)]);
    client
        .begin_pull(&store, &request, &response)
        .unwrap()
        .finish(&mut store)
        .unwrap();
    assert_eq!(client.last_synced(vault), previous);
    assert_eq!(
        store.authenticated_time(),
        Some(100_000 + u64::from(server.next))
    );
    let next = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    assert_eq!(
        client.begin_pull(&store, &next, &response).err(),
        Some(SyncError::Tampered)
    );
}

#[test]
fn a_post_dated_receipt_is_refused_and_does_not_block_later_syncs() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let before = store.authenticated_time();
    let registry = client.state().registry_head();
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let year_ahead = (100 + 365 * 24 * 60 * 60) * 1000;
    let post_dated = server.heads_at(&client, registry, vec![head(&client, vault)], year_ahead);
    assert_eq!(
        client.begin_pull(&store, &request, &post_dated).err(),
        Some(SyncError::Expired)
    );
    assert_eq!(store.authenticated_time(), before);

    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let honest = server.heads(&client, registry, vec![head(&client, vault)]);
    client
        .begin_pull(&store, &request, &honest)
        .unwrap()
        .finish(&mut store)
        .unwrap();
    assert_eq!(
        store.authenticated_time(),
        Some(100_000 + u64::from(server.next))
    );
}

#[test]
fn a_conflict_does_not_adopt_the_server_hint_and_a_verified_retry_advances() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    store.create_folder(vault, "Offline edit", None).unwrap();
    let local = store.sync_state().unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let push = client
        .push_vault(
            &store.sync_signer().unwrap(),
            &store.sync_state().unwrap(),
            vault,
            server.stamp(),
        )
        .unwrap();
    let response = SyncErrorBody::head_moved(HeadRef { seq, hash })
        .to_cbor()
        .unwrap();
    assert_eq!(
        client.accept_push(&mut store, push, 409, &response),
        Ok(PushOutcome::HeadMoved)
    );
    assert_eq!(head(&client, vault), previous);
    assert!(
        client
            .push_vault(&store.sync_signer().unwrap(), &local, vault, server.stamp(),)
            .is_err()
    );
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let heads = server.heads(&client, registry, vec![previous]);
    client
        .begin_pull(&store, &request, &heads)
        .unwrap()
        .finish(&mut store)
        .unwrap();
    let retry = client
        .push_vault(
            &store.sync_signer().unwrap(),
            &store.sync_state().unwrap(),
            vault,
            server.stamp(),
        )
        .unwrap();
    let response = CommitWriteResponse {
        receipt: server
            .receipt(
                &client,
                registry,
                vec![ReceiptVault {
                    vault,
                    seq,
                    hash,
                    counter,
                }],
            )
            .to_cbor(),
    };
    assert_eq!(
        client.accept_push(&mut store, retry, 200, &response.to_cbor().unwrap()),
        Ok(PushOutcome::Accepted)
    );
    assert_eq!(head(&client, vault).hash, hash);
}

#[test]
fn unauthenticated_records_never_enter_the_verified_snapshot() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let folder = store.folders(vault).unwrap()[0].0;
    store.rename_folder(vault, folder, "Edited").unwrap();
    let local = store.sync_state().unwrap();
    let (commit, records) = local.vault_snapshot(vault).unwrap();
    let (seq, hash, _) = local.vault_head(vault).unwrap();
    let mut older = client.state().vault_snapshot(vault).unwrap().1;
    let mut invented = records.clone();
    invented[0].state = WireRecordState::Live {
        envelope: vec![42],
        wrapped_key: vec![43],
    };
    let mut wrong_state = records.clone();
    wrong_state[0].state = WireRecordState::Deleted;
    for invalid in [vec![], std::mem::take(&mut older), invented, wrong_state] {
        let request = client
            .heads(&store.sync_signer().unwrap(), server.stamp())
            .unwrap();
        let response = server.heads(
            &client,
            registry,
            vec![ReceiptVault {
                seq,
                hash,
                ..previous
            }],
        );
        let mut pull = client.begin_pull(&store, &request, &response).unwrap();
        let read = pull
            .vault(&store.sync_signer().unwrap(), vault, server.stamp())
            .unwrap()
            .unwrap();
        let response = CommitsReadResponse {
            commits: vec![commit.clone()],
            records: invalid,
            receipt: None,
        };
        assert_eq!(
            pull.accept_vault(&read, &response.to_cbor().unwrap()),
            Err(SyncError::Vault(VaultError::Tampered))
        );
        assert!(pull.finish(&mut store).is_err());
        assert_eq!(head(&client, vault), previous);
    }
}

#[test]
fn an_invalid_registry_suffix_cannot_change_the_pin() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = client.state().registry_head();
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let response = server.heads(
        &client,
        (previous.0 + 1, [0x11; 32]),
        vec![head(&client, vault)],
    );
    let mut pull = client.begin_pull(&store, &request, &response).unwrap();
    let registry = pull
        .registry(&store.sync_signer().unwrap(), server.stamp())
        .unwrap()
        .unwrap();
    let response = RegistryResponse {
        entries: vec![vec![0xf6]],
        receipt: None,
    };
    assert!(
        pull.accept_registry(&registry, &response.to_cbor().unwrap())
            .is_err()
    );
    assert!(pull.finish(&mut store).is_err());
    assert_eq!(client.state().registry_head(), previous);
}

#[test]
fn a_live_record_cannot_replace_a_signed_tombstone() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let (_, live) = client.state().vault_snapshot(vault).unwrap();
    store.delete_folder(vault, live[0].item).unwrap();
    let local = store.sync_state().unwrap();
    let (commit, tombstones) = local.vault_snapshot(vault).unwrap();
    let (seq, hash, _) = local.vault_head(vault).unwrap();
    let mut resurrection = live;
    resurrection[0].version = tombstones[0].version;
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let response = server.heads(
        &client,
        registry,
        vec![ReceiptVault {
            seq,
            hash,
            ..previous
        }],
    );
    let mut pull = client.begin_pull(&store, &request, &response).unwrap();
    let read = pull
        .vault(&store.sync_signer().unwrap(), vault, server.stamp())
        .unwrap()
        .unwrap();
    let response = CommitsReadResponse {
        commits: vec![commit],
        records: resurrection,
        receipt: None,
    };
    assert_eq!(
        pull.accept_vault(&read, &response.to_cbor().unwrap()),
        Err(SyncError::Vault(VaultError::Tampered))
    );
    assert!(pull.finish(&mut store).is_err());
    assert_eq!(head(&client, vault), previous);
}

#[test]
fn a_lost_push_response_is_acknowledged_only_after_verifying_the_signed_head_and_commit() {
    let (dir, mut store, client, mut server, vault) = fixture();
    store.create_folder(vault, "Pending", None).unwrap();
    let local = store.sync_state().unwrap();
    let push = client
        .push_vault(&store.sync_signer().unwrap(), &local, vault, server.stamp())
        .unwrap();
    let payload = CommitWriteRequest::from_cbor(push.request().unwrap().body()).unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let registry = local.registry_head();

    drop(client);
    drop(store);
    let mut store = VaultStore::unlock(
        &dir.0.join("vault.sqlite"),
        Unlock::Password(b"correct horse battery"),
    )
    .unwrap();
    let mut client = Client::open(&store).unwrap();
    assert!(head(&client, vault).seq < seq);
    let request = client
        .heads(&store.sync_signer().unwrap(), server.stamp())
        .unwrap();
    let response = server.heads(
        &client,
        registry,
        vec![ReceiptVault {
            vault,
            seq,
            hash,
            counter,
        }],
    );
    let mut pull = client.begin_pull(&store, &request, &response).unwrap();
    let read = pull
        .vault(&store.sync_signer().unwrap(), vault, server.stamp())
        .unwrap()
        .unwrap();
    let response = CommitsReadResponse {
        commits: vec![payload.commit],
        records: payload.records,
        receipt: None,
    }
    .to_cbor()
    .unwrap();
    pull.accept_vault(&read, &response).unwrap();
    pull.finish(&mut store).unwrap();
    assert_eq!(head(&Client::open(&store).unwrap(), vault).hash, hash);
}

#[test]
fn pairing_uses_confirmed_mailbox_and_verified_bootstrap_pins() {
    exercise_pairing(false);
}

#[test]
fn pairing_detects_a_conflicting_signed_registry_branch() {
    exercise_pairing(true);
}

fn pairing_info() -> obsidian_sync::ServerInfo {
    obsidian_sync::ServerInfo {
        identity: obsidian_sync::AccountIdentity::Local,
        versions: vec![1],
        pairing_commit_reveal: true,
        signup_mode: obsidian_sync::SignupMode::Open,
        receipt_key: SigningKey::generate().unwrap().verifying_key(),
        limits: obsidian_sync::ServerLimits::default(),
        breach_source: None,
    }
}

fn exchange_pairing_nonces(
    offer: &mut obsidian_sync::PairingOffer,
    client: &Client,
    store: &VaultStore,
    now: u64,
    stamp: RequestStamp,
) -> (obsidian_sync::PairingScan, Vec<u8>) {
    use obsidian_sync::{MailboxCreateRequest, MailboxReadResponse, PairingScan};
    let qr = offer.qr().to_cbor().unwrap();
    let mut scan = PairingScan::new(client, &qr, now, &pairing_info()).unwrap();
    assert!(scan.code().is_err());
    assert!(offer.code().is_err());
    let request = scan.challenge(client, store, stamp).unwrap();
    let challenge = MailboxCreateRequest::from_cbor(request.body()).unwrap();
    let body = MailboxReadResponse {
        blob: challenge.blob,
    }
    .to_cbor()
    .unwrap();
    let (_, reveal, code) = offer.reveal(&body, now).unwrap();
    scan.accept_reveal(&reveal, now).unwrap();
    offer.accept_reveal(204, code).unwrap();
    assert_eq!(scan.code().unwrap(), offer.code().unwrap());
    (scan, reveal)
}

fn scan_with_reveal(
    client: &Client,
    store: &VaultStore,
    qr: &[u8],
    reveal: &[u8],
    now: u64,
    stamp: RequestStamp,
) -> obsidian_sync::PairingScan {
    let mut scan = obsidian_sync::PairingScan::new(client, qr, now, &pairing_info()).unwrap();
    scan.challenge(client, store, stamp).unwrap();
    scan.accept_reveal(reveal, now).unwrap();
    scan
}

#[test]
fn pairing_rejects_a_missing_capability_and_an_invalid_or_repeated_reveal() {
    use obsidian_sync::{MailboxCreateRequest, MailboxReadResponse, PairingOffer, PairingScan};

    let (_dir, store, client, mut server, _) = fixture();
    let now = 101_000;
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let qr = offer.qr().to_cbor().unwrap();
    let mut without = pairing_info();
    without.pairing_commit_reveal = false;
    let without = obsidian_sync::ServerInfo::from_cbor(&without.to_cbor().unwrap()).unwrap();
    assert!(matches!(
        PairingOffer::new(SERVER.to_owned(), now, &without),
        Err(SyncError::UnsupportedVersion)
    ));
    assert!(matches!(
        PairingScan::new(&client, &qr, now, &without),
        Err(SyncError::UnsupportedVersion)
    ));

    let mut scan = PairingScan::new(&client, &qr, now, &pairing_info()).unwrap();
    let request = scan.challenge(&client, &store, server.stamp()).unwrap();
    let challenge = MailboxCreateRequest::from_cbor(request.body()).unwrap();
    assert!(matches!(
        challenge.kind,
        obsidian_sync::MailboxKind::PairingChallenge { .. }
    ));
    let body = MailboxReadResponse {
        blob: challenge.blob,
    }
    .to_cbor()
    .unwrap();
    let (_, reveal, code) = offer.reveal(&body, now).unwrap();
    let mut wrong = reveal.clone();
    *wrong.last_mut().unwrap() ^= 1;
    assert_eq!(scan.accept_reveal(&wrong, now), Err(SyncError::Tampered));
    assert!(scan.code().is_err());
    assert!(offer.accept_reveal(409, code).is_err());
    assert!(offer.code().is_err());
    scan.accept_reveal(&reveal, now).unwrap();
    assert!(scan.accept_reveal(&reveal, now).is_err());
    offer.accept_reveal(204, code).unwrap();
    assert!(offer.accept_reveal(204, code).is_err());
}

fn exercise_pairing(forked: bool) {
    use obsidian_sync::{
        MailboxCreateRequest, MailboxCreateResponse, MailboxKind, MailboxReadResponse,
        PAIRING_TTL_MS, PairingOffer, PairingScan, RegistryAppendRequest, RegistryAppendResponse,
    };
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct SignedEntry {
        body: serde_bytes::ByteBuf,
    }

    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let now = 101_000;
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let qr = offer.qr().to_cbor().unwrap();
    let id = *offer.qr().pairing_id();
    assert!(matches!(
        PairingScan::new(&client, &qr, now + PAIRING_TTL_MS, &pairing_info()),
        Err(SyncError::Expired)
    ));

    let (scan, reveal) = exchange_pairing_nonces(&mut offer, &client, &store, now, server.stamp());
    let code = offer.code().unwrap();
    let (alternative, fork_scan) = loop {
        let mut other = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
        let (other_scan, _) =
            exchange_pairing_nonces(&mut other, &client, &store, now, server.stamp());
        if other.code().unwrap() != code {
            break (other, other_scan);
        }
    };
    assert!(matches!(
        scan.confirm(
            &client,
            &store,
            Unlock::Password(b"correct horse battery"),
            alternative.code().unwrap(),
            now,
            server.stamp(),
        ),
        Err(SyncError::Tampered)
    ));

    let append = |scan: PairingScan, code, stamp| {
        scan.confirm(
            &client,
            &store,
            Unlock::Password(b"correct horse battery"),
            code,
            now,
            stamp,
        )
        .unwrap()
    };
    let fork = append(fork_scan, alternative.code().unwrap(), server.stamp());
    let pairing = append(scan, code, server.stamp());
    let mut fork_entries = client.state().registry_entries().to_vec();
    fork_entries.extend(
        RegistryAppendRequest::from_cbor(fork.request().body())
            .unwrap()
            .entries,
    );

    let mut entries = client.state().registry_entries().to_vec();
    let appended = RegistryAppendRequest::from_cbor(pairing.request().body())
        .unwrap()
        .entries;
    let body: SignedEntry = ciborium::from_reader(appended[0].as_slice()).unwrap();
    let pin = (
        client.state().registry_head().0 + 1,
        obsidian_crypto::sha256(&body.body),
    );
    entries.extend(appended);
    let receipt = RegistryAppendResponse {
        receipt: server.receipt(&client, pin, vec![]).to_cbor(),
    };
    let mut mailbox = pairing
        .accept(
            &mut client,
            &mut store,
            &receipt.to_cbor().unwrap(),
            now,
            server.stamp(),
        )
        .unwrap();
    assert_eq!(Client::open(&store).unwrap().state().registry_head(), pin);
    let again = scan_with_reveal(&client, &store, &qr, &reveal, now, server.stamp());
    let again_code = again.code().unwrap();
    assert!(
        again
            .confirm(
                &client,
                &store,
                Unlock::Password(b"correct horse battery"),
                again_code,
                now,
                server.stamp(),
            )
            .is_err()
    );
    let resume = |scan: PairingScan, code, at, stamp| {
        scan.resume(
            &client,
            &store,
            Unlock::Password(b"correct horse battery"),
            code,
            at,
            stamp,
        )
    };
    use obsidian_sync::PairingRevealRequest;
    let unknown_nonce = [0x31; 32];
    let unknown = obsidian_sync::PairingQr::new(
        random_bytes().unwrap(),
        zeroize::Zeroizing::new(random_bytes().unwrap()),
        alternative.qr().dek_pub().clone(),
        offer.qr().dsk_pub(),
        SERVER.to_owned(),
        now + PAIRING_TTL_MS - 1,
        obsidian_sync::pairing_commitment(&unknown_nonce),
    )
    .unwrap();
    let unknown_scan = scan_with_reveal(
        &client,
        &store,
        &unknown.to_cbor().unwrap(),
        &PairingRevealRequest {
            nonce: unknown_nonce,
        }
        .to_cbor(),
        now,
        server.stamp(),
    );
    let unknown_code = unknown_scan.code().unwrap();
    assert!(matches!(
        resume(unknown_scan, Some(unknown_code), now, server.stamp()),
        Err(SyncError::Vault(VaultError::NotFound))
    ));
    let swapped_nonce = [0x32; 32];
    let swapped = obsidian_sync::PairingQr::new(
        id,
        zeroize::Zeroizing::new(random_bytes().unwrap()),
        alternative.qr().dek_pub().clone(),
        offer.qr().dsk_pub(),
        SERVER.to_owned(),
        now + PAIRING_TTL_MS - 1,
        obsidian_sync::pairing_commitment(&swapped_nonce),
    )
    .unwrap();
    let swapped_scan = scan_with_reveal(
        &client,
        &store,
        &swapped.to_cbor().unwrap(),
        &PairingRevealRequest {
            nonce: swapped_nonce,
        }
        .to_cbor(),
        now,
        server.stamp(),
    );
    let swapped_code = swapped_scan.code().unwrap();
    assert!(matches!(
        resume(swapped_scan, Some(swapped_code), now, server.stamp()),
        Err(SyncError::Vault(VaultError::NotFound))
    ));
    let expired_scan = scan_with_reveal(&client, &store, &qr, &reveal, now, server.stamp());
    let expired_code = expired_scan.code().unwrap();
    assert!(matches!(
        resume(
            expired_scan,
            Some(expired_code),
            now + PAIRING_TTL_MS,
            server.stamp()
        ),
        Err(SyncError::Expired)
    ));
    let unconfirmed = scan_with_reveal(&client, &store, &qr, &reveal, now, server.stamp());
    assert!(resume(unconfirmed, None, now, server.stamp()).is_ok());
    let resume_scan = scan_with_reveal(&client, &store, &qr, &reveal, now, server.stamp());
    let resume_code = resume_scan.code().unwrap();
    let resumed = resume(resume_scan, Some(resume_code), now, server.stamp()).unwrap();
    assert_eq!(
        MailboxCreateRequest::from_cbor(resumed.request(now).unwrap().body())
            .unwrap()
            .kind,
        MailboxCreateRequest::from_cbor(mailbox.request(now).unwrap().body())
            .unwrap()
            .kind
    );
    let original_body = mailbox.request(now).unwrap().body().to_vec();
    let original_proof = mailbox.request(now).unwrap().proof().unwrap().to_owned();
    mailbox
        .refresh_request(&client, &store, now, server.stamp())
        .unwrap();
    let request = mailbox.request(now).unwrap();
    assert_eq!(request.body(), original_body);
    assert_ne!(request.proof().unwrap(), original_proof);
    let proof = RequestProof::from_header(request.proof().unwrap()).unwrap();
    assert_eq!(proof.htu(), request.url());
    assert_eq!(proof.ath(), &obsidian_crypto::sha256(&original_body));

    assert_eq!(request.url(), format!("{SERVER}/v1/mailboxes"));
    let create = MailboxCreateRequest::from_cbor(request.body()).unwrap();
    let read = offer.read(code, now).unwrap();
    assert_eq!(
        read.url,
        format!("{SERVER}/v1/mailboxes/{}", hex::encode(id))
    );
    assert_eq!(
        create.kind,
        MailboxKind::Pairing {
            id,
            read_secret_hash: obsidian_crypto::sha256(read.secret)
        }
    );
    let stored = |ahead| {
        let created = MailboxCreateResponse {
            id,
            expires_at: Some(now + PAIRING_TTL_MS + ahead),
        };
        mailbox.accept(&created.to_cbor(), now)
    };
    stored(0).unwrap();
    stored(60_000).unwrap();
    assert!(matches!(stored(60_001), Err(SyncError::InvalidField)));
    let response = MailboxReadResponse { blob: create.blob }.to_cbor().unwrap();

    let pending = offer.accept(code, &response, now).unwrap();
    let proof = pending.registry_request(None, now, server.stamp()).unwrap();
    assert_eq!(proof.htu(), format!("{SERVER}/v1/registry"));

    if forked {
        assert!(matches!(
            pending.verify_registry(fork_entries, now),
            Err(SyncError::Fork)
        ));
        return;
    }
    let mut bootstrap = pending.verify_registry(entries, now).unwrap();
    let proof = bootstrap
        .snapshot_request(vault, None, now, server.stamp())
        .unwrap();
    let page = format!("{}.{}", "a".repeat(64), "b".repeat(32));
    let next = bootstrap
        .snapshot_request(vault, Some(&page), now, server.stamp())
        .unwrap();
    assert_eq!(next.htu(), format!("{}?page={page}", proof.htu()));
    let reserved = bootstrap
        .snapshot_request(vault, Some("a&b=+/%"), now, server.stamp())
        .unwrap();
    assert_eq!(
        reserved.htu(),
        format!("{}?page=a%26b%3D%2B%2F%25", proof.htu())
    );
    let (seq, hash, _) = client.state().vault_head(vault).unwrap();
    let sign_receipt = |jti, hash, counter| {
        ServerReceipt::sign(
            &server.key,
            SERVER,
            proof.account(),
            proof.device(),
            jti,
            now,
            pin,
            vec![ReceiptVault {
                vault,
                seq,
                hash,
                counter,
            }],
        )
        .unwrap()
    };
    let mut wrong_hash = hash;
    wrong_hash[0] ^= 1;
    assert!(matches!(
        bootstrap.verify_snapshot_receipt(&proof, &sign_receipt([0; 16], hash, 0)),
        Err(SyncError::Tampered)
    ));
    assert!(matches!(
        bootstrap.verify_snapshot_receipt(&proof, &sign_receipt(*proof.jti(), wrong_hash, 0)),
        Err(SyncError::Fork)
    ));
    assert!(matches!(
        bootstrap.verify_snapshot_receipt(&proof, &sign_receipt(*proof.jti(), hash, 1)),
        Err(SyncError::Counter(_))
    ));
    let year_ahead = ServerReceipt::sign(
        &server.key,
        SERVER,
        proof.account(),
        proof.device(),
        *proof.jti(),
        now + 365 * 24 * 60 * 60 * 1000,
        pin,
        vec![ReceiptVault {
            vault,
            seq,
            hash,
            counter: 0,
        }],
    )
    .unwrap();
    assert!(matches!(
        bootstrap.verify_snapshot_receipt(&proof, &year_ahead),
        Err(SyncError::Expired)
    ));
    let receipt = sign_receipt(*proof.jti(), hash, 0);
    bootstrap.verify_snapshot_receipt(&proof, &receipt).unwrap();
    let (head, records) = client.state().vault_snapshot(vault).unwrap();
    let mut history = store
        .sync_signer()
        .unwrap()
        .first_upload_history(vault, &head)
        .unwrap();
    history.push(head);
    assert!(history.len() > 1);
    assert!(matches!(
        bootstrap.receive_snapshot(vault, &history[1..], records.clone(), receipt.clone()),
        Err(SyncError::Vault(VaultError::Rollback))
    ));
    let mut altered = history.clone();
    altered[0] = history[1].clone();
    assert!(
        bootstrap
            .receive_snapshot(vault, &altered, records.clone(), receipt.clone())
            .is_err()
    );
    assert!(!records.is_empty());
    assert!(matches!(
        bootstrap.receive_snapshot(vault, &history, Vec::new(), receipt.clone()),
        Err(SyncError::Vault(VaultError::Tampered))
    ));
    bootstrap
        .receive_snapshot(vault, &history, records, receipt)
        .unwrap();
    let state = bootstrap.finish(now).unwrap().state;
    assert_eq!(state.registry_head(), pin);
    assert_eq!(state.device().0, id);
    assert_eq!(state.vault_head(vault).unwrap().2, 0);

    let wrong_code = alternative.code().unwrap();
    assert!(matches!(
        alternative.accept(wrong_code, &response, now),
        Err(SyncError::InvalidField)
    ));
}

#[test]
fn pairing_rejects_ciphertext_for_a_substituted_dek_even_with_the_same_mailbox_id() {
    use obsidian_crypto::SealingKey;
    use obsidian_sync::{
        MailboxReadResponse, PairingOffer, PairingPayload, PairingQr, SealedPairingPayload,
    };
    use obsidian_vault::AccountId;
    use zeroize::Zeroizing;

    let now = 101_000;
    let (_dir, store, client, mut server, _) = fixture();
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    exchange_pairing_nonces(&mut offer, &client, &store, now, server.stamp());
    let code = offer.code().unwrap();
    let alternate = SealingKey::from_seed(&SymmetricKey::from_bytes([0x81; 32])).unwrap();
    let qr = offer.qr();
    let substituted = PairingQr::new(
        *qr.pairing_id(),
        Zeroizing::new(*qr.read_secret()),
        alternate.public_key(),
        qr.dsk_pub(),
        qr.server().to_owned(),
        qr.expiry(),
        qr.commit(),
    )
    .unwrap();
    let payload = PairingPayload::new(
        Zeroizing::new([0x82; 32]),
        0,
        AccountId([0x83; 16]),
        HeadRef {
            seq: 1,
            hash: [0x84; 32],
        },
        vec![],
        vec![],
    )
    .unwrap();
    let blob = SealedPairingPayload::seal(&substituted, &payload)
        .unwrap()
        .to_cbor();
    let response = MailboxReadResponse { blob }.to_cbor().unwrap();
    assert!(matches!(
        offer.accept(code, &response, now),
        Err(SyncError::Tampered)
    ));
}

#[test]
fn pairing_refuses_a_payload_from_an_account_other_than_the_verified_approver() {
    use obsidian_sync::{MailboxReadResponse, PairingOffer, PairingPayload, SealedPairingPayload};
    use obsidian_vault::DeviceId;

    let now = 101_000;
    let (_dir, store, client, mut server, _) = fixture();
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let (scan, _) = exchange_pairing_nonces(&mut offer, &client, &store, now, server.stamp());
    let code = offer.code().unwrap();
    assert_eq!(scan.code().unwrap(), code);

    let (_other_dir, other_store, other_client, _, _) = fixture();
    assert_ne!(other_client.state().account(), client.state().account());
    let qr = offer.qr();
    let mut candidate = other_client.state().clone();
    let mut receipts = vec![candidate.registry_receipt().unwrap().to_cbor()];
    let mut vaults = Vec::new();
    for vault in candidate.vault_ids() {
        let (seq, hash, _) = candidate.vault_head(vault).unwrap();
        let receipt = candidate.receipt(vault).unwrap().to_cbor();
        if !receipts.contains(&receipt) {
            receipts.push(receipt);
        }
        vaults.push(obsidian_sync::VaultPin { vault, seq, hash });
    }
    let key = other_store
        .prepare_pairing(
            &mut candidate,
            DeviceId(*qr.pairing_id()),
            qr.dsk_pub(),
            qr.dek_pub().clone(),
            Unlock::Password(b"correct horse battery").into(),
        )
        .unwrap();
    let (seq, hash) = candidate.registry_head();
    let payload = PairingPayload::new(
        key.into_zeroizing(),
        candidate.epoch(),
        candidate.account(),
        HeadRef { seq, hash },
        vaults,
        receipts,
    )
    .unwrap();
    let blob = SealedPairingPayload::seal(qr, &payload).unwrap().to_cbor();
    let response = MailboxReadResponse { blob }.to_cbor().unwrap();

    let pending = offer.accept(code, &response, now).unwrap();
    assert_eq!(
        pending
            .verify_registry(candidate.registry_entries().to_vec(), now)
            .err(),
        Some(SyncError::Vault(VaultError::Tampered))
    );
}

#[test]
fn a_pull_can_restart_on_authenticated_registry_movement_without_dropping_the_observation() {
    use obsidian_sync::{PairingOffer, RegistryAppendRequest};

    #[derive(serde::Deserialize)]
    struct SignedEntry {
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    }

    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let now = 100_000;
    let previous = client.state().registry_head();
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let (scan, _) = exchange_pairing_nonces(&mut offer, &client, &store, now, server.stamp());
    let append = scan
        .confirm(
            &client,
            &store,
            Unlock::Password(b"correct horse battery"),
            offer.code().unwrap(),
            now,
            server.stamp(),
        )
        .unwrap();
    let entries = RegistryAppendRequest::from_cbor(append.request().body())
        .unwrap()
        .entries;
    let body: SignedEntry = ciborium::from_reader(entries[0].as_slice()).unwrap();
    let advanced = (previous.0 + 1, obsidian_crypto::sha256(&body.body));
    store.create_folder(vault, "Pending", None).unwrap();
    let local = store.sync_state().unwrap();
    let push = client
        .push_vault(&store.sync_signer().unwrap(), &local, vault, server.stamp())
        .unwrap();
    let payload = CommitWriteRequest::from_cbor(push.request().unwrap().body()).unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let remote = ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    };
    let signer = store.sync_signer().unwrap();
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, previous, vec![remote.clone()]);
    let stamp = server.stamp();
    let response = CommitsReadResponse {
        commits: vec![payload.commit],
        records: payload.records,
        receipt: Some(
            server
                .receipt(&client, advanced, vec![remote.clone()])
                .to_cbor(),
        ),
    }
    .to_cbor()
    .unwrap();
    {
        let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
        let wrong_read = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
        assert_eq!(
            pull.accept_vault(&wrong_read, &response),
            Err(SyncError::Tampered)
        );
        let read = pull.vault(&signer, vault, stamp).unwrap().unwrap();
        assert_eq!(
            pull.accept_vault(&read, &response),
            Err(SyncError::HeadAdvanced)
        );
    }
    assert_eq!(client.state().registry_head(), previous);
    for (pin, expected) in [
        (previous, SyncError::Vault(VaultError::Rollback)),
        ((advanced.0, [0x55; 32]), SyncError::Fork),
    ] {
        let request = client.heads(&signer, server.stamp()).unwrap();
        let heads = server.heads(&client, pin, vec![remote.clone()]);
        assert_eq!(
            client.begin_pull(&store, &request, &heads).err(),
            Some(expected)
        );
    }
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, advanced, vec![remote.clone()]);
    let registry_stamp = server.stamp();
    let vault_stamp = server.stamp();
    let response = CommitsReadResponse {
        receipt: Some(server.receipt(&client, advanced, vec![remote]).to_cbor()),
        ..CommitsReadResponse::from_cbor(&response).unwrap()
    }
    .to_cbor()
    .unwrap();
    let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
    let read = pull.registry(&signer, registry_stamp).unwrap().unwrap();
    pull.accept_registry(
        &read,
        &RegistryResponse {
            entries,
            receipt: None,
        }
        .to_cbor()
        .unwrap(),
    )
    .unwrap();
    let read = pull.vault(&signer, vault, vault_stamp).unwrap().unwrap();
    pull.accept_vault(&read, &response).unwrap();
    pull.finish(&mut store).unwrap();
    assert_eq!(client.state().registry_head(), advanced);
    assert_eq!(head(&client, vault).hash, hash);
}

#[test]
fn a_refreshed_pull_checks_vault_pins_inside_the_returned_chain() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let mut commits = Vec::new();
    let mut records = BTreeMap::new();
    let original = client.state().vault_snapshot(vault).unwrap().1;
    for name in ["First", "Second", "Third"] {
        store.create_folder(vault, name, None).unwrap();
        let (commit, snapshot) = store.sync_state().unwrap().vault_snapshot(vault).unwrap();
        commits.push(commit);
        for record in snapshot {
            if !original.contains(&record) {
                records.insert(record.item, record);
            }
        }
    }
    let (seq, hash, counter) = store.sync_state().unwrap().vault_head(vault).unwrap();
    let latest = ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    };
    let first_observation = ReceiptVault {
        seq: previous.seq + 1,
        hash: [0x11; 32],
        ..previous
    };
    let next_observation = ReceiptVault {
        seq: previous.seq + 2,
        hash: [0x22; 32],
        ..previous
    };
    let signer = store.sync_signer().unwrap();
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, registry, vec![first_observation]);
    let read_stamp = server.stamp();
    let records: Vec<_> = records.into_values().collect();
    let response = CommitsReadResponse {
        commits: commits[..2].to_vec(),
        records: records.clone(),
        receipt: Some(
            server
                .receipt(&client, registry, vec![next_observation])
                .to_cbor(),
        ),
    }
    .to_cbor()
    .unwrap();
    {
        let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
        let read = pull.vault(&signer, vault, read_stamp).unwrap().unwrap();
        assert_eq!(
            pull.accept_vault(&read, &response),
            Err(SyncError::HeadAdvanced)
        );
    }

    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, registry, vec![latest.clone()]);
    let read_stamp = server.stamp();
    let response = CommitsReadResponse {
        commits,
        records,
        receipt: Some(server.receipt(&client, registry, vec![latest]).to_cbor()),
    }
    .to_cbor()
    .unwrap();
    {
        let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
        let read = pull.vault(&signer, vault, read_stamp).unwrap().unwrap();
        assert_eq!(
            pull.accept_vault(&read, &response),
            Err(SyncError::Vault(VaultError::Fork))
        );
    }
    assert_eq!(head(&client, vault), previous);
}

#[test]
fn a_paged_pull_refuses_a_signed_head_far_beyond_the_pinned_one() {
    let (_dir, store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let signer = store.sync_signer().unwrap();
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(
        &client,
        registry,
        vec![ReceiptVault {
            seq: previous.seq + (1 << 40),
            hash: [0x99; 32],
            ..previous.clone()
        }],
    );
    let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
    let read = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
    assert_eq!(pull.page_vault(&read), Err(SyncError::TooLarge));
}

#[test]
fn a_paged_pull_accepts_a_history_gap_up_to_the_commit_limit() {
    let (_dir, store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let signer = store.sync_signer().unwrap();
    for (gap, outcome) in [(100_000, Ok(true)), (100_001, Err(SyncError::TooLarge))] {
        let request = client.heads(&signer, server.stamp()).unwrap();
        let heads = server.heads(
            &client,
            registry,
            vec![ReceiptVault {
                seq: previous.seq + gap,
                hash: [0x99; 32],
                ..previous.clone()
            }],
        );
        let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
        let read = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
        assert_eq!(pull.page_vault(&read), outcome);
    }
}

#[test]
fn a_paged_pull_refuses_history_beyond_the_byte_limit() {
    let (_dir, store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    let signer = store.sync_signer().unwrap();
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(
        &client,
        registry,
        vec![ReceiptVault {
            seq: previous.seq + 100,
            hash: [0x99; 32],
            ..previous.clone()
        }],
    );
    let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
    let read = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
    assert!(pull.page_vault(&read).unwrap());
    let page = |len| {
        CommitsReadResponse {
            commits: vec![vec![0x42; len]],
            records: Vec::new(),
            receipt: None,
        }
        .to_cbor()
        .unwrap()
    };
    let mebibyte = 1024 * 1024;
    for _ in 0..64 {
        let history = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
        pull.accept_vault(&history, &page(mebibyte)).unwrap();
    }
    let history = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
    assert_eq!(
        pull.accept_vault(&history, &page(1)),
        Err(SyncError::TooLarge)
    );
}

#[test]
fn a_paged_pull_of_a_real_commit_completes_within_the_limits() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    store.create_folder(vault, "Next", None).unwrap();
    let local = store.sync_state().unwrap();
    let (commit, records) = local.vault_snapshot(vault).unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let target = ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    };
    assert_eq!(seq, previous.seq + 1);
    let signer = store.sync_signer().unwrap();
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, registry, vec![target.clone()]);
    let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
    let read = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
    assert!(pull.page_vault(&read).unwrap());
    let history = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
    let response = CommitsReadResponse {
        commits: vec![commit.clone()],
        records: Vec::new(),
        receipt: None,
    }
    .to_cbor()
    .unwrap();
    pull.accept_vault(&history, &response).unwrap();
    let stamp = server.stamp();
    let snapshot = pull.vault(&signer, vault, stamp).unwrap().unwrap();
    let response = SnapshotPageResponse {
        commit,
        records,
        next_page: None,
        receipt: ServerReceipt::sign(
            &server.key,
            SERVER,
            local.account(),
            local.device(),
            stamp.jti,
            200_000,
            registry,
            vec![target],
        )
        .unwrap()
        .to_cbor(),
    }
    .to_cbor()
    .unwrap();
    pull.accept_vault(&snapshot, &response).unwrap();
    assert!(
        pull.vault(&signer, vault, server.stamp())
            .unwrap()
            .is_none()
    );
}

#[test]
fn bounded_history_accepts_the_commit_limit_and_refuses_one_more() {
    assert_eq!(ensure_history_span(100_000), Ok(()));
    assert_eq!(ensure_history_span(100_001), Err(SyncError::TooLarge));
    assert_eq!(ensure_history_span(u64::MAX), Err(SyncError::TooLarge));
}

#[test]
fn bounded_history_accepts_the_byte_limit_and_refuses_one_more() {
    let limit = 64 * 1024 * 1024;
    let mut history = Vec::new();
    buffer_history(&mut history, vec![vec![0x42; limit - 1]], 10).unwrap();
    buffer_history(&mut history, vec![vec![0x42; 1]], 10).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(
        buffer_history(&mut history, vec![vec![0x42; 1]], 10),
        Err(SyncError::TooLarge)
    );
    assert_eq!(history.len(), 2);
}

#[test]
fn bounded_history_keeps_only_the_wanted_commits() {
    let mut history = Vec::new();
    buffer_history(&mut history, vec![vec![1], vec![2], vec![3]], 2).unwrap();
    assert_eq!(history, vec![vec![1], vec![2]]);
}

#[test]
fn bounded_snapshot_accepts_the_record_limit_and_refuses_one_more() {
    assert_eq!(
        ensure_snapshot_capacity(MAX_RECORDS_PER_VAULT - 1, 1),
        Ok(())
    );
    assert_eq!(
        ensure_snapshot_capacity(MAX_RECORDS_PER_VAULT, 1),
        Err(SyncError::TooLarge)
    );
    assert_eq!(
        ensure_snapshot_capacity(usize::MAX, 1),
        Err(SyncError::TooLarge)
    );
}

struct TestTransport<F>(F);

impl<F> obsidian_sync::session::Transport for TestTransport<F>
where
    F: FnMut(obsidian_sync::session::HttpRequest) -> obsidian_sync::session::HttpResponse,
{
    fn send(
        &mut self,
        request: obsidian_sync::session::HttpRequest,
    ) -> Result<obsidian_sync::session::HttpResponse, obsidian_sync::session::SessionError> {
        Ok((self.0)(request))
    }
}

#[test]
fn maintenance_status_reads_server_wire_and_only_falls_back_on_404() {
    use obsidian_sync::MaintenanceStatus;
    use obsidian_sync::session::{HttpRequest, HttpResponse, Session, SessionError};

    let (_dir, _store, client, _server, _vault) = fixture();
    let read = |status, body: &[u8]| {
        Session::new(TestTransport(|request: HttpRequest| {
            assert_eq!(request.method, HttpMethod::Get);
            assert_eq!(request.url, format!("{SERVER}/v1/instance/maintenance"));
            assert!(request.headers.is_empty());
            assert!(request.body.is_empty());
            HttpResponse {
                status,
                body: body.to_vec(),
            }
        }))
        .maintenance_status(&client)
    };
    let disabled = MaintenanceStatus {
        enabled: false,
        banner: String::new(),
    };
    assert_eq!(read(200, b"\xa2fbanner`genabled\xf4"), Ok(disabled.clone()));
    assert_eq!(
        read(
            200,
            b"\xa2fbannerx0Scheduled maintenance\n<em>Sync resumes soon</em>genabled\xf5",
        ),
        Ok(MaintenanceStatus {
            enabled: true,
            banner: "Scheduled maintenance\n<em>Sync resumes soon</em>".to_owned(),
        })
    );
    assert_eq!(read(404, b"\xa1eerrorinot-found"), Ok(disabled));
    assert_eq!(
        read(200, b"\xa0"),
        Err(SessionError::Sync(SyncError::Malformed))
    );
    for status in [201, 204, 302, 401, 403, 405, 429, 500, 503] {
        assert_eq!(
            read(status, b"\xa2fbanner`genabled\xf4"),
            Err(SessionError::Refused { status, code: None })
        );
    }
}

#[test]
fn session_sync_repulls_only_after_a_maintenance_write_refusal() {
    use obsidian_sync::SyncErrorCode;
    use obsidian_sync::session::{HttpRequest, HttpResponse, PROOF_HEADER, Session, SessionError};

    let (_dir, mut store, mut client, server, vault) = fixture();
    store.create_folder(vault, "Pending", None).unwrap();
    let (seq, hash) = client.state().registry_head();
    let remote = head(&client, vault);
    let local_head = store.sync_state().unwrap().vault_head(vault);
    for (code, sync, expected_reads) in [
        (None, true, 1),
        (Some(SyncErrorCode::Other("busy".to_owned())), true, 1),
        (Some(SyncErrorCode::Maintenance), false, 0),
        (Some(SyncErrorCode::Maintenance), true, 2),
    ] {
        let mut reads = 0;
        let mut writes = 0;
        let mut session = Session::new(TestTransport(|request: HttpRequest| {
            if request.method == HttpMethod::Post {
                assert!(request.url.ends_with("/commits"));
                writes += 1;
                return HttpResponse {
                    status: 503,
                    body: code.as_ref().map_or_else(
                        || vec![0xff],
                        |error| {
                            SyncErrorBody {
                                error: error.clone(),
                                head: None,
                                retry_after: None,
                            }
                            .to_cbor()
                            .unwrap()
                        },
                    ),
                };
            }
            if request.url.ends_with("/service-accounts/writes") {
                return HttpResponse {
                    status: 404,
                    body: Vec::new(),
                };
            }
            assert!(request.url.ends_with("/heads"));
            reads += 1;
            let proof = RequestProof::from_header(
                &request
                    .headers
                    .iter()
                    .find(|(key, _)| *key == PROOF_HEADER)
                    .unwrap()
                    .1,
            )
            .unwrap();
            let receipt = ServerReceipt::sign(
                &server.key,
                SERVER,
                proof.account(),
                proof.device(),
                *proof.jti(),
                100_100 + reads,
                (seq, hash),
                vec![remote.clone()],
            )
            .unwrap();
            HttpResponse {
                status: 200,
                body: HeadsResponse {
                    registry: HeadRef { seq, hash },
                    vaults: vec![VaultHead {
                        vault,
                        seq: remote.seq,
                        hash: remote.hash,
                        counter: remote.counter,
                    }],
                    receipt: receipt.to_cbor(),
                }
                .to_cbor()
                .unwrap(),
            }
        }));
        let result = if sync {
            session.sync(&mut client, &mut store)
        } else {
            session.push(&mut client, &mut store)
        };
        let expected = if expected_reads == 2 {
            Ok(())
        } else {
            Err(SessionError::Refused { status: 503, code })
        };
        assert_eq!(result, expected);
        assert_eq!((reads, writes), (expected_reads, 1));
        assert_eq!(store.sync_state().unwrap().vault_head(vault), local_head);
        assert_eq!(head(&client, vault), remote);
    }
}

fn join_against(
    seq: u64,
    pages: Vec<Vec<obsidian_sync::WireRecord>>,
    history: impl FnMut(usize) -> Option<Vec<Vec<u8>>>,
) -> (obsidian_sync::session::SessionError, usize) {
    let (error, reads, _) = join_with_registry(seq, pages, history, 0, |_| None);
    (error, reads)
}

fn join_with_registry(
    seq: u64,
    pages: Vec<Vec<obsidian_sync::WireRecord>>,
    mut history: impl FnMut(usize) -> Option<Vec<Vec<u8>>>,
    registry_ahead: u64,
    mut registry_page: impl FnMut(usize) -> Option<Vec<Vec<u8>>>,
) -> (obsidian_sync::session::SessionError, usize, usize) {
    use obsidian_sync::session::{HttpResponse, PROOF_HEADER, Session};
    use obsidian_sync::{
        MailboxCreateRequest, MailboxReadResponse, PairingOffer, RegistryAppendRequest,
        RegistryAppendResponse,
    };
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct SignedEntry {
        body: serde_bytes::ByteBuf,
    }

    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let now = 101_000;
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let stamp = server.stamp();
    let (scan, _) = exchange_pairing_nonces(&mut offer, &client, &store, now, stamp);
    let code = scan.code().unwrap();
    let pairing = scan
        .confirm(
            &client,
            &store,
            Unlock::Password(b"correct horse battery"),
            code,
            now,
            server.stamp(),
        )
        .unwrap();
    let appended = RegistryAppendRequest::from_cbor(pairing.request().body())
        .unwrap()
        .entries;
    let body: SignedEntry = ciborium::from_reader(appended[0].as_slice()).unwrap();
    let pin = (
        client.state().registry_head().0 + 1,
        obsidian_crypto::sha256(&body.body),
    );
    let mut entries = client.state().registry_entries().to_vec();
    entries.extend(appended);
    let receipt = RegistryAppendResponse {
        receipt: server.receipt(&client, pin, vec![]).to_cbor(),
    };
    let mailbox = pairing
        .accept(
            &mut client,
            &mut store,
            &receipt.to_cbor().unwrap(),
            now,
            server.stamp(),
        )
        .unwrap();
    let blob = MailboxCreateRequest::from_cbor(mailbox.request(now).unwrap().body())
        .unwrap()
        .blob;
    let pending = offer
        .accept(code, &MailboxReadResponse { blob }.to_cbor().unwrap(), now)
        .unwrap();

    let claimed = match registry_ahead {
        0 => pin,
        ahead => (pin.0 + ahead, [0x77; 32]),
    };
    let key = server.key;
    let mut served = 0;
    let mut reads = 0;
    let mut registry_reads = 0;
    let transport = TestTransport(|request: obsidian_sync::session::HttpRequest| {
        let ok = |body| HttpResponse { status: 200, body };
        let unavailable = || HttpResponse {
            status: 503,
            body: Vec::new(),
        };
        if request.url.contains("/v1/registry?after=") {
            registry_reads += 1;
            return registry_page(registry_reads).map_or_else(unavailable, |entries| {
                ok(RegistryResponse {
                    entries,
                    receipt: None,
                }
                .to_cbor()
                .unwrap())
            });
        }
        if request.url.ends_with("/v1/registry") {
            return ok(RegistryResponse {
                entries: entries.clone(),
                receipt: None,
            }
            .to_cbor()
            .unwrap());
        }
        let header = &request
            .headers
            .iter()
            .find(|(name, _)| *name == PROOF_HEADER)
            .unwrap()
            .1;
        let proof = RequestProof::from_header(header).unwrap();
        if request.url.contains("/snapshot") {
            served += 1;
            return ok(SnapshotPageResponse {
                commit: vec![0x55],
                records: pages[served - 1].clone(),
                next_page: (served < pages.len()).then(|| format!("page{served}")),
                receipt: ServerReceipt::sign(
                    &key,
                    SERVER,
                    proof.account(),
                    proof.device(),
                    *proof.jti(),
                    now,
                    claimed,
                    vec![ReceiptVault {
                        vault,
                        seq,
                        hash: [0x99; 32],
                        counter: 0,
                    }],
                )
                .unwrap()
                .to_cbor(),
            }
            .to_cbor()
            .unwrap());
        }
        assert!(request.url.contains("/commits?history"));
        reads += 1;
        match history(reads) {
            Some(commits) => ok(CommitsReadResponse {
                commits,
                records: Vec::new(),
                receipt: None,
            }
            .to_cbor()
            .unwrap()),
            None => unavailable(),
        }
    });
    let error = Session::new(transport).join(pending, now).err().unwrap();
    (error, reads, registry_reads)
}

#[test]
fn joining_verifies_a_registry_advance_before_reading_further_pages() {
    let (error, reads, registry_reads) = join_with_registry(
        1000,
        vec![vec![]],
        |_| None,
        1_000_000,
        |_| Some(vec![vec![0x42; 64]; 256]),
    );
    assert!(!refused(&error), "{error:?}");
    assert_eq!((reads, registry_reads), (0, 1));
}

fn deleted_records(range: std::ops::Range<u32>) -> Vec<obsidian_sync::WireRecord> {
    range
        .map(|index| {
            let mut item = [0; 16];
            item[12..].copy_from_slice(&index.to_be_bytes());
            obsidian_sync::WireRecord {
                item: obsidian_vault::ItemId(item),
                version: 1,
                state: WireRecordState::Deleted,
            }
        })
        .collect()
}

fn refused(error: &obsidian_sync::session::SessionError) -> bool {
    matches!(
        error,
        obsidian_sync::session::SessionError::Refused { status: 503, .. }
    )
}

#[test]
fn joining_accepts_snapshot_records_up_to_the_vault_limit() {
    let limit = MAX_RECORDS_PER_VAULT as u32;
    let (error, reads) = join_against(1000, vec![deleted_records(0..limit)], |_| None);
    assert!(refused(&error), "{error:?}");
    assert_eq!(reads, 1);
    let (error, reads) = join_against(
        1000,
        vec![deleted_records(0..limit), deleted_records(limit..limit + 1)],
        |_| None,
    );
    assert_eq!(error, SyncError::TooLarge.into());
    assert_eq!(reads, 0);
}

#[test]
fn joining_accepts_history_up_to_the_commit_limit() {
    const MAX_PAGED_HISTORY_COMMITS: u64 = 100_000;

    let page = |reads| (reads == 1).then(|| vec![vec![0x42]]);
    let (error, reads) = join_against(MAX_PAGED_HISTORY_COMMITS - 1, vec![vec![]], page);
    assert!(refused(&error), "{error:?}");
    assert_eq!(reads, 2);
    let (error, reads) = join_against(MAX_PAGED_HISTORY_COMMITS, vec![vec![]], page);
    assert_eq!(error, SyncError::TooLarge.into());
    assert_eq!(reads, 0);
}

#[test]
fn joining_refuses_history_beyond_the_byte_limit() {
    let mebibyte = 1024 * 1024;
    let full = 64;
    let (error, reads) = join_against(1000, vec![vec![]], |reads| {
        Some(if reads <= full {
            vec![vec![0x42; mebibyte]]
        } else {
            vec![vec![0x42]]
        })
    });
    assert_eq!(error, SyncError::TooLarge.into());
    assert_eq!(reads, full + 1);
}

#[test]
fn a_paged_pull_percent_encodes_the_snapshot_page_token() {
    let (_dir, mut store, mut client, mut server, vault) = fixture();
    let previous = head(&client, vault);
    let registry = client.state().registry_head();
    store.create_folder(vault, "Next", None).unwrap();
    let local = store.sync_state().unwrap();
    let (commit, records) = local.vault_snapshot(vault).unwrap();
    let (seq, hash, counter) = local.vault_head(vault).unwrap();
    let target = ReceiptVault {
        vault,
        seq,
        hash,
        counter,
    };
    assert_eq!(seq, previous.seq + 1);
    let issued = format!("{}.{}", "a".repeat(64), "b".repeat(32));
    let cases = [
        ("a&b=+/%", "a%26b%3D%2B%2F%25"),
        ("a#b", "a%23b"),
        ("caf\u{e9}", "caf%C3%A9"),
        ("-._~", "-._~"),
        (issued.as_str(), issued.as_str()),
    ];
    for (token, encoded) in cases {
        let signer = store.sync_signer().unwrap();
        let request = client.heads(&signer, server.stamp()).unwrap();
        let heads = server.heads(&client, registry, vec![target.clone()]);
        let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
        let read = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
        assert!(pull.page_vault(&read).unwrap());
        let history = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
        let response = CommitsReadResponse {
            commits: vec![commit.clone()],
            records: Vec::new(),
            receipt: None,
        }
        .to_cbor()
        .unwrap();
        pull.accept_vault(&history, &response).unwrap();
        let stamp = server.stamp();
        let snapshot = pull.vault(&signer, vault, stamp).unwrap().unwrap();
        let response = SnapshotPageResponse {
            commit: commit.clone(),
            records: records[..1].to_vec(),
            next_page: Some(token.to_owned()),
            receipt: ServerReceipt::sign(
                &server.key,
                SERVER,
                local.account(),
                local.device(),
                stamp.jti,
                200_000,
                registry,
                vec![target.clone()],
            )
            .unwrap()
            .to_cbor(),
        }
        .to_cbor()
        .unwrap();
        pull.accept_vault(&snapshot, &response).unwrap();
        let next = pull.vault(&signer, vault, server.stamp()).unwrap().unwrap();
        assert!(
            next.url().ends_with(&format!("/snapshot?page={encoded}")),
            "{}",
            next.url()
        );
        let proof = RequestProof::from_header(next.proof().unwrap()).unwrap();
        assert_eq!(proof.htu(), next.url());
    }
}

#[test]
fn a_pull_verifies_a_recovery_replacement_and_its_epoch_on_separate_registry_pages() {
    let page = |entries: &[Vec<u8>]| {
        RegistryResponse {
            entries: entries.to_vec(),
            receipt: None,
        }
        .to_cbor()
        .unwrap()
    };
    let (_dir, mut store, mut client, mut server, vault) = fixture_with(with_recovery_key);
    let previous = client.state().registry_head();
    let entries = recovery_replacement(&client, &mut store, &mut server);
    let (first, second) = entries.split_at(entries.len() - 1);
    let signer = store.sync_signer().unwrap();
    let cut = (
        previous.0 + first.len() as u64,
        entry_hash(&first[first.len() - 1]),
    );
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, cut, vec![head(&client, vault)]);
    let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
    let read = pull.registry(&signer, server.stamp()).unwrap().unwrap();
    assert_eq!(
        pull.accept_registry(&read, &page(first)),
        Err(SyncError::Vault(VaultError::InvalidField))
    );
    assert_eq!(client.state().registry_head(), previous);
    let target = (previous.0 + entries.len() as u64, entry_hash(&second[0]));
    let request = client.heads(&signer, server.stamp()).unwrap();
    let heads = server.heads(&client, target, vec![head(&client, vault)]);
    let mut pull = client.begin_pull(&store, &request, &heads).unwrap();
    let read = pull.registry(&signer, server.stamp()).unwrap().unwrap();
    pull.accept_registry(&read, &page(first)).unwrap();
    let read = pull.registry(&signer, server.stamp()).unwrap().unwrap();
    pull.accept_registry(&read, &page(second)).unwrap();
    assert!(pull.registry(&signer, server.stamp()).unwrap().is_none());
    assert!(pull.epoch(&signer, server.stamp()).unwrap().is_some());
}

fn with_recovery_key(store: &mut VaultStore) {
    store.create_recovery_key().unwrap();
    store.mark_recovery_key_displayed().unwrap();
}

fn entry_hash(entry: &[u8]) -> obsidian_sync::Hash {
    #[derive(serde::Deserialize)]
    struct SignedEntry {
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    }

    let signed: SignedEntry = ciborium::from_reader(entry).unwrap();
    obsidian_crypto::sha256(&signed.body)
}

fn recovery_replacement(
    client: &Client,
    store: &mut VaultStore,
    server: &mut Server,
) -> Vec<Vec<u8>> {
    use obsidian_crypto::RecoveryKey;
    use obsidian_sync::EpochRotation;
    use obsidian_vault::{Rotation, RotationPassword, RotationRecovery};

    let replacement = RecoveryKey::generate().unwrap();
    EpochRotation::prepare(
        client,
        store,
        Rotation {
            recovery: RotationRecovery::Replace(&replacement),
            device_key: None,
            password: Some(RotationPassword::Current(b"correct horse battery")),
        },
        None,
        None,
        server.stamp(),
    )
    .unwrap();
    store
        .pending_linked_epoch()
        .unwrap()
        .unwrap()
        .entries()
        .to_vec()
}

#[test]
fn pairing_verifies_a_recovery_replacement_and_its_epoch_on_separate_registry_pages() {
    use obsidian_sync::{
        MailboxCreateRequest, MailboxCreateResponse, MailboxReadResponse, PAIRING_TTL_MS,
        PairingOffer, RegistryAppendRequest, RegistryAppendResponse,
    };

    let (_dir, mut store, mut client, mut server, _) = fixture_with(with_recovery_key);
    let now = 101_000;
    let mut offer = PairingOffer::new(SERVER.to_owned(), now, &pairing_info()).unwrap();
    let stamp = server.stamp();
    let (scan, _) = exchange_pairing_nonces(&mut offer, &client, &store, now, stamp);
    let code = scan.code().unwrap();
    let pairing = scan
        .confirm(
            &client,
            &store,
            Unlock::Password(b"correct horse battery"),
            code,
            now,
            server.stamp(),
        )
        .unwrap();
    let mut entries = client.state().registry_entries().to_vec();
    let appended = RegistryAppendRequest::from_cbor(pairing.request().body())
        .unwrap()
        .entries;
    let pin = (
        client.state().registry_head().0 + 1,
        entry_hash(&appended[0]),
    );
    entries.extend(appended);
    let receipt = RegistryAppendResponse {
        receipt: server.receipt(&client, pin, vec![]).to_cbor(),
    };
    let mailbox = pairing
        .accept(
            &mut client,
            &mut store,
            &receipt.to_cbor().unwrap(),
            now,
            server.stamp(),
        )
        .unwrap();
    let create = MailboxCreateRequest::from_cbor(mailbox.request(now).unwrap().body()).unwrap();
    mailbox
        .accept(
            &MailboxCreateResponse {
                id: *offer.qr().pairing_id(),
                expires_at: Some(now + PAIRING_TTL_MS),
            }
            .to_cbor(),
            now,
        )
        .unwrap();
    let response = MailboxReadResponse { blob: create.blob }.to_cbor().unwrap();
    let mut bootstrap = offer
        .accept(code, &response, now)
        .unwrap()
        .verify_registry(entries, now)
        .unwrap();
    let advance = recovery_replacement(&client, &mut store, &mut server);
    let (first, second) = advance.split_at(advance.len() - 1);
    let cut = (
        pin.0 + first.len() as u64,
        entry_hash(&first[first.len() - 1]),
    );
    let target = (pin.0 + advance.len() as u64, entry_hash(&second[0]));
    assert_eq!(
        bootstrap.receive_registry_page(first, cut),
        Err(SyncError::Vault(VaultError::InvalidField))
    );
    assert_eq!(
        bootstrap.receive_registry_page(first, target),
        Ok(Some(cut.0))
    );
    assert_eq!(
        bootstrap.receive_registry_page(second, target),
        Err(SyncError::HeadAdvanced)
    );
}

#[test]
fn an_emergency_snapshot_page_needs_one_signed_head_for_the_requested_vault_and_jti() {
    let (_dir, store, client, mut server, vault) = fixture();
    let registry = client.state().registry_head();
    let (commit, records) = store.sync_state().unwrap().vault_snapshot(vault).unwrap();
    let ours = head(&client, vault);
    let theirs = ReceiptVault {
        vault: VaultId([0x44; 16]),
        ..ours.clone()
    };
    let stamp = server.stamp();
    let request = emergency::read_snapshot(
        &client,
        &store,
        EmergencyGrantId([9; 16]),
        vault,
        None,
        stamp,
    )
    .unwrap();
    let page = |jti: [u8; 16], vaults: Vec<ReceiptVault>, next_page: Option<String>| {
        let bytes = SnapshotPageResponse {
            commit: commit.clone(),
            records: if next_page.is_some() {
                Vec::new()
            } else {
                records.clone()
            },
            next_page,
            receipt: ServerReceipt::sign(
                &server.key,
                SERVER,
                client.state().account(),
                client.state().device(),
                jti,
                100_000,
                registry,
                vaults,
            )
            .unwrap()
            .to_cbor(),
        }
        .to_cbor()
        .unwrap();
        emergency::verify_snapshot_page(&client, &request, vault, &bytes).map(|(_, head)| head)
    };
    assert_eq!(
        page(stamp.jti, vec![ours.clone()], None),
        Ok((ours.seq, ours.hash))
    );
    for (jti, vaults, next_page) in [
        (stamp.jti, vec![theirs.clone()], None),
        (
            stamp.jti,
            {
                let mut both = vec![ours.clone(), theirs];
                both.sort_by_key(|head| head.vault);
                both
            },
            None,
        ),
        (stamp.jti, Vec::new(), None),
        ([0xEE; 16], vec![ours.clone()], None),
        (stamp.jti, vec![ours], Some("next".to_owned())),
    ] {
        assert_eq!(page(jti, vaults, next_page), Err(SyncError::Tampered));
    }
}

#[test]
fn only_a_confirmed_answer_cancels_a_recovery_or_denies_an_emergency_request() {
    use obsidian_sync::SyncErrorCode;
    use obsidian_sync::session::{HttpRequest, HttpResponse, Session, SessionError};

    let (_dir, store, client, _server, _vault) = fixture();
    let claim = [0xc1; 16];
    let refusal = |status, error| HttpResponse {
        status,
        body: SyncErrorBody {
            error,
            head: None,
            retry_after: None,
        }
        .to_cbor()
        .unwrap(),
    };
    let plain = |status, body: &[u8]| HttpResponse {
        status,
        body: body.to_vec(),
    };
    let cancel = |answer: &HttpResponse, listed: &[[u8; 16]]| {
        Session::new(TestTransport(|request: HttpRequest| {
            assert_eq!(request.method, HttpMethod::Delete);
            assert_eq!(
                request.url,
                format!("{SERVER}/v1/recovery/claims/{}", "c1".repeat(16))
            );
            answer.clone()
        }))
        .cancel_recovery(&client, &store, &listed.iter().copied().collect(), claim)
    };
    let deny = |answer: &HttpResponse| {
        Session::new(TestTransport(|request: HttpRequest| {
            assert_eq!(request.method, HttpMethod::Post);
            assert_eq!(
                request.url,
                format!("{SERVER}/v1/emergency/grants/{}/deny", "c1".repeat(16))
            );
            answer.clone()
        }))
        .deny_emergency_request(&client, &store, EmergencyGrantId(claim))
    };

    let done = plain(204, b"");
    assert_eq!(cancel(&done, &[]), Ok(()));
    assert_eq!(deny(&done), Ok(()));

    let gone = refusal(404, SyncErrorCode::NotFound);
    let not_found = Err(SessionError::Refused {
        status: 404,
        code: Some(SyncErrorCode::NotFound),
    });
    assert_eq!(cancel(&gone, &[claim]), Ok(()));
    assert_eq!(cancel(&gone, &[]), not_found);
    assert_eq!(cancel(&gone, &[[0xc2; 16]]), not_found);
    assert_eq!(deny(&gone), not_found);

    for answer in [
        plain(200, b""),
        plain(202, b""),
        plain(404, b""),
        plain(404, b"<html>Not Found</html>"),
        plain(502, b"<html>Bad Gateway</html>"),
        refusal(401, SyncErrorCode::Proof),
        refusal(404, SyncErrorCode::Proof),
        refusal(409, SyncErrorCode::Conflict),
        refusal(410, SyncErrorCode::AccountGone),
        refusal(410, SyncErrorCode::NotFound),
        refusal(503, SyncErrorCode::Maintenance),
    ] {
        for outcome in [cancel(&answer, &[claim]), deny(&answer)] {
            assert!(
                matches!(outcome, Err(SessionError::Refused { status, .. }) if status == answer.status),
                "{answer:?}: {outcome:?}"
            );
        }
    }
}

#[test]
fn account_deletion_operation_requests_and_reply_checks() {
    use obsidian_account::{AccountDeletion, AccountId as AuthAccountId, SessionKey};
    use obsidian_sync::auth::{
        AccountDeletionAction, AccountDeletionOperation, AccountDeletionOperationRequest,
        AccountDeletionRequest, AccountDeletionState, DELETION_BLOCKED, DELETION_EXPIRED,
        DELETION_SUPERSEDED, decode_account_deletion_operation,
        execute_cancel_account_deletion_operation_request,
        execute_schedule_account_deletion_operation_request,
        issue_account_deletion_operation_request, lookup_account_deletion_operation_request,
    };
    use obsidian_sync::cbor::{decode_canonical, encode};
    use serde_bytes::ByteArray;

    let (_dir, store, client, _server, _vault) = fixture();
    let op_id = [0x42; 16];
    let hex_id = "42".repeat(16);
    let stamp = RequestStamp {
        now_secs: 1_800_000_000,
        jti: [1; 16],
    };

    let issue = issue_account_deletion_operation_request(
        &client,
        &store,
        op_id,
        AccountDeletionAction::Schedule,
        stamp,
    )
    .unwrap();
    assert_eq!(issue.method(), HttpMethod::Post);
    assert_eq!(
        issue.url(),
        format!("{SERVER}/v1/account/deletion/operations")
    );
    assert!(issue.proof().is_some());
    let decoded_issue: AccountDeletionOperationRequest =
        decode_canonical(issue.body(), 256).unwrap();
    assert_eq!(decoded_issue.id.into_array(), op_id);
    assert_eq!(decoded_issue.action, AccountDeletionAction::Schedule);

    let account = AuthAccountId(client.state().account().0);
    let login = [0x11; 16];
    let session_key = SessionKey::from_bytes([0x22; 64]);
    let exec_schedule = execute_schedule_account_deletion_operation_request(
        &client,
        &store,
        op_id,
        account,
        login,
        &session_key,
        stamp,
    )
    .unwrap();
    assert_eq!(exec_schedule.method(), HttpMethod::Post);
    assert_eq!(
        exec_schedule.url(),
        format!("{SERVER}/v1/account/deletion/operations/{hex_id}")
    );
    assert!(exec_schedule.proof().is_some());
    let decoded_exec: AccountDeletionRequest = decode_canonical(exec_schedule.body(), 256).unwrap();
    assert_eq!(decoded_exec.login.into_array(), login);
    AccountDeletion {
        account,
        login,
        device: client.state().device().0,
    }
    .verify(&session_key, &decoded_exec.mac.into_array())
    .unwrap();

    let exec_cancel =
        execute_cancel_account_deletion_operation_request(&client, &store, op_id, stamp).unwrap();
    assert_eq!(exec_cancel.method(), HttpMethod::Post);
    assert_eq!(
        exec_cancel.url(),
        format!("{SERVER}/v1/account/deletion/operations/{hex_id}")
    );
    assert!(exec_cancel.body().is_empty());
    assert!(exec_cancel.proof().is_some());

    let lookup = lookup_account_deletion_operation_request(&client, &store, op_id, stamp).unwrap();
    assert_eq!(lookup.method(), HttpMethod::Get);
    assert_eq!(
        lookup.url(),
        format!("{SERVER}/v1/account/deletion/operations/{hex_id}")
    );
    assert!(lookup.body().is_empty());
    assert!(lookup.proof().is_some());

    let open = AccountDeletionOperation {
        id: ByteArray::new(op_id),
        state: AccountDeletionState::Open,
        action: AccountDeletionAction::Schedule,
        due_at: None,
        refusal: None,
        expires_at: 1_800_000_600,
    };
    assert_eq!(
        decode_account_deletion_operation(
            &encode(&open),
            op_id,
            AccountDeletionAction::Schedule,
            None,
        ),
        Ok(open)
    );

    let settled_schedule = AccountDeletionOperation {
        id: ByteArray::new(op_id),
        state: AccountDeletionState::Settled,
        action: AccountDeletionAction::Schedule,
        due_at: Some(1_800_600_000),
        refusal: None,
        expires_at: 1_800_000_600,
    };
    assert_eq!(
        decode_account_deletion_operation(
            &encode(&settled_schedule),
            op_id,
            AccountDeletionAction::Schedule,
            Some(1_800_000_600),
        ),
        Ok(settled_schedule)
    );

    let settled_cancel = AccountDeletionOperation {
        id: ByteArray::new(op_id),
        state: AccountDeletionState::Settled,
        action: AccountDeletionAction::Cancel,
        due_at: None,
        refusal: None,
        expires_at: 1_800_000_600,
    };
    assert_eq!(
        decode_account_deletion_operation(
            &encode(&settled_cancel),
            op_id,
            AccountDeletionAction::Cancel,
            Some(1_800_000_600),
        ),
        Ok(settled_cancel)
    );

    for refusal in [DELETION_EXPIRED, DELETION_SUPERSEDED, DELETION_BLOCKED] {
        let refused = AccountDeletionOperation {
            id: ByteArray::new(op_id),
            state: AccountDeletionState::Refused,
            action: AccountDeletionAction::Schedule,
            due_at: None,
            refusal: Some(refusal.to_owned()),
            expires_at: 1_800_000_600,
        };
        assert_eq!(
            decode_account_deletion_operation(
                &encode(&refused),
                op_id,
                AccountDeletionAction::Schedule,
                Some(1_800_000_600),
            ),
            Ok(refused)
        );
    }

    assert_eq!(
        decode_account_deletion_operation(
            &encode(&AccountDeletionOperation {
                id: ByteArray::new([0x99; 16]),
                state: AccountDeletionState::Open,
                action: AccountDeletionAction::Schedule,
                due_at: None,
                refusal: None,
                expires_at: 1_800_000_600,
            }),
            op_id,
            AccountDeletionAction::Schedule,
            None,
        ),
        Err(SyncError::StaleResponse)
    );
    assert_eq!(
        decode_account_deletion_operation(
            &encode(&AccountDeletionOperation {
                id: ByteArray::new(op_id),
                state: AccountDeletionState::Open,
                action: AccountDeletionAction::Cancel,
                due_at: None,
                refusal: None,
                expires_at: 1_800_000_600,
            }),
            op_id,
            AccountDeletionAction::Schedule,
            None,
        ),
        Err(SyncError::StaleResponse)
    );
    assert_eq!(
        decode_account_deletion_operation(
            &encode(&AccountDeletionOperation {
                id: ByteArray::new(op_id),
                state: AccountDeletionState::Open,
                action: AccountDeletionAction::Schedule,
                due_at: None,
                refusal: None,
                expires_at: 1_800_000_700,
            }),
            op_id,
            AccountDeletionAction::Schedule,
            Some(1_800_000_600),
        ),
        Err(SyncError::StaleResponse)
    );
    for invalid in [
        AccountDeletionOperation {
            id: ByteArray::new(op_id),
            state: AccountDeletionState::Settled,
            action: AccountDeletionAction::Schedule,
            due_at: None,
            refusal: None,
            expires_at: 1_800_000_600,
        },
        AccountDeletionOperation {
            id: ByteArray::new(op_id),
            state: AccountDeletionState::Settled,
            action: AccountDeletionAction::Cancel,
            due_at: Some(1_800_600_000),
            refusal: None,
            expires_at: 1_800_000_600,
        },
        AccountDeletionOperation {
            id: ByteArray::new(op_id),
            state: AccountDeletionState::Refused,
            action: AccountDeletionAction::Schedule,
            due_at: None,
            refusal: Some("other".to_owned()),
            expires_at: 1_800_000_600,
        },
        AccountDeletionOperation {
            id: ByteArray::new(op_id),
            state: AccountDeletionState::Refused,
            action: AccountDeletionAction::Cancel,
            due_at: None,
            refusal: Some(DELETION_BLOCKED.to_owned()),
            expires_at: 1_800_000_600,
        },
        AccountDeletionOperation {
            id: ByteArray::new(op_id),
            state: AccountDeletionState::Open,
            action: AccountDeletionAction::Schedule,
            due_at: None,
            refusal: None,
            expires_at: 0,
        },
    ] {
        assert_eq!(
            decode_account_deletion_operation(&encode(&invalid), op_id, invalid.action, None,),
            Err(SyncError::InvalidField),
            "{invalid:?}"
        );
    }
    assert!(
        decode_account_deletion_operation(
            b"not-cbor",
            op_id,
            AccountDeletionAction::Schedule,
            None,
        )
        .is_err()
    );
}
