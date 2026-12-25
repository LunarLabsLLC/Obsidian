use super::epochs::rotate_keys;
use super::*;
use obsidian_account::AccountId;
use obsidian_keys::{
    DirectoryEntry, IdentityKeys, IssuerHead, MembershipChange, MembershipEntry, MembershipLog,
    Pin, Role, VerifiedIdentity,
};
use obsidian_server::audit::export_json_lines;
use obsidian_sync::membership::{self, MembershipBatch};

fn both(check: impl Fn(&Harness)) {
    check(&Harness::sqlite());
    if let Some(h) = Harness::postgres() {
        check(&h);
    }
}

pub(super) struct Member {
    pub(super) account: AccountId,
    pub(super) dev: Device,
    pub(super) keys: IdentityKeys,
    pub(super) id: VerifiedIdentity,
}

impl Member {
    pub(super) fn new(h: &Harness, session: &mut Session<Wire<'_>>) -> Self {
        Self::enrolled(h, session, false)
    }

    fn enrolled(h: &Harness, session: &mut Session<Wire<'_>>, rotated: bool) -> Self {
        let owner = h.owner();
        let mut dev = first_device(h, session, &owner);
        if rotated {
            rotate_keys(session, &mut dev);
        }
        let keys = dev.store.identity_keys().unwrap();
        let entry = DirectoryEntry::first(owner.account.id, &keys);
        let (_, id, _) = Pin::trust_on_first_use(&entry).unwrap();
        Self {
            account: owner.account.id,
            dev,
            keys,
            id,
        }
    }

    pub(super) fn signer(&self) -> (&IdentityKeys, &VerifiedIdentity) {
        (&self.keys, &self.id)
    }
}

pub(super) fn append(
    session: &mut Session<Wire<'_>>,
    member: &Member,
    vault: VaultId,
    entries: &[&MembershipEntry],
) -> HttpResponse {
    let batch = MembershipBatch {
        entries: entries.iter().map(|entry| (*entry).clone()).collect(),
    };
    let request = membership::append_request(
        &member.dev.client,
        &member.dev.store,
        vault,
        &batch,
        stamp(),
    )
    .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn read(
    session: &mut Session<Wire<'_>>,
    member: &Member,
    vault: VaultId,
    after: Option<u64>,
) -> HttpResponse {
    let request =
        membership::read_request(&member.dev.client, &member.dev.store, vault, after, stamp())
            .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn entries(response: &HttpResponse) -> Vec<MembershipEntry> {
    assert_eq!(response.status, 200);
    MembershipBatch::from_cbor(&response.body).unwrap().entries
}

fn refusal(response: &HttpResponse) -> (u16, String) {
    let body = SyncErrorBody::from_cbor(&response.body).unwrap();
    (response.status, body.error.as_str().to_owned())
}

fn stored(h: &Harness) -> i64 {
    h.rt.block_on(
        sqlx::query_scalar("SELECT COUNT(*) FROM vault_membership").fetch_one(&h.server.state.db),
    )
    .unwrap()
}

fn membership_events(h: &Harness) -> usize {
    h.rt.block_on(
        sqlx::query_scalar::<_, String>(
            "SELECT event FROM audit_log WHERE event = 'vault.membership.appended'",
        )
        .fetch_all(&h.server.state.db),
    )
    .unwrap()
    .len()
}

fn set_maintenance(h: &Harness, enabled: i64) {
    h.rt.block_on(
        sqlx::query("UPDATE instance_maintenance SET enabled = $1")
            .bind(enabled)
            .execute(&h.server.state.db),
    )
    .unwrap();
}

fn add(member: &Member, role: Role) -> MembershipChange {
    MembershipChange::Add {
        member: member.account,
        role,
    }
}

#[test]
fn fresh_and_rotated_accounts_both_sign_a_genesis() {
    both(|h| {
        let mut session = h.session();
        for (rotated, byte) in [(false, 0x61), (true, 0x62)] {
            let member = Member::enrolled(h, &mut session, rotated);
            assert_eq!(member.dev.store.epoch(), u64::from(rotated));
            let vault = VaultId([byte; 16]);
            let (_, genesis) = MembershipLog::genesis(vault, 1, member.signer()).unwrap();
            assert_eq!(
                append(&mut session, &member, vault, &[&genesis]).status,
                201
            );
            assert_eq!(
                entries(&read(&mut session, &member, vault, None)),
                [genesis]
            );
        }
    });
}

#[test]
fn managers_build_the_log_and_current_members_read_it() {
    both(|h| {
        let mut session = h.session();
        let alice = Member::new(h, &mut session);
        let bob = Member::new(h, &mut session);
        let carol = Member::new(h, &mut session);
        let dave = Member::new(h, &mut session);
        let vault = VaultId([0x5a; 16]);

        let (mut log, genesis) = MembershipLog::genesis(vault, 1, alice.signer()).unwrap();
        assert_eq!(append(&mut session, &alice, vault, &[&genesis]).status, 201);
        assert_eq!(append(&mut session, &alice, vault, &[&genesis]).status, 204);

        let add_bob = log.issue(add(&bob, Role::Edit), alice.signer()).unwrap();
        let add_carol = log.issue(add(&carol, Role::View), alice.signer()).unwrap();
        assert_eq!(
            append(&mut session, &alice, vault, &[&add_bob, &add_carol]).status,
            201
        );
        let promote = log
            .issue(
                MembershipChange::ChangeRole {
                    member: carol.account,
                    role: Role::Edit,
                },
                alice.signer(),
            )
            .unwrap();
        assert_eq!(append(&mut session, &alice, vault, &[&promote]).status, 201);
        let remove = log
            .issue(
                MembershipChange::Remove {
                    member: carol.account,
                },
                alice.signer(),
            )
            .unwrap();
        let epoch = log
            .issue(MembershipChange::Epoch { epoch: 2 }, alice.signer())
            .unwrap();
        assert_eq!(
            append(&mut session, &alice, vault, &[&remove, &epoch]).status,
            201
        );
        assert_eq!(
            append(&mut session, &alice, vault, &[&genesis, &add_bob]).status,
            204
        );

        let all = entries(&read(&mut session, &alice, vault, None));
        assert_eq!(
            all,
            [&genesis, &add_bob, &add_carol, &promote, &remove, &epoch].map(Clone::clone)
        );
        let identities = [&alice, &bob, &carol, &dave];
        let verified = MembershipLog::verify(&all, Some(&log.head()), |account| {
            identities
                .iter()
                .find(|member| member.account == account)
                .map(|member| member.id.clone())
        })
        .unwrap();
        assert_eq!(verified.epoch(), 2);
        assert_eq!(verified.role(bob.account), Some(Role::Edit));
        assert_eq!(verified.role(carol.account), None);

        assert_eq!(
            entries(&read(&mut session, &bob, vault, Some(3))),
            [remove.clone(), epoch.clone()]
        );
        assert_eq!(read(&mut session, &carol, vault, None).status, 404);
        assert_eq!(read(&mut session, &dave, vault, None).status, 404);
        assert_eq!(
            read(&mut session, &alice, VaultId([0x5b; 16]), None).status,
            404
        );

        assert_eq!(stored(h), 6);
        assert_eq!(membership_events(h), 4);
    });
}

#[test]
fn the_relay_refuses_what_clients_refuse() {
    both(|h| {
        let mut session = h.session();
        let alice = Member::new(h, &mut session);
        let bob = Member::new(h, &mut session);
        let carol = Member::new(h, &mut session);
        let dave = Member::new(h, &mut session);
        let vault = VaultId([0x6c; 16]);

        let (mut log, genesis) = MembershipLog::genesis(vault, 1, alice.signer()).unwrap();
        let add_bob = log.issue(add(&bob, Role::Edit), alice.signer()).unwrap();
        let add_carol = log
            .issue(add(&carol, Role::Manage), alice.signer())
            .unwrap();
        let remove = log
            .issue(
                MembershipChange::Remove {
                    member: carol.account,
                },
                alice.signer(),
            )
            .unwrap();
        let epoch = log
            .issue(MembershipChange::Epoch { epoch: 2 }, alice.signer())
            .unwrap();
        assert_eq!(
            append(
                &mut session,
                &alice,
                vault,
                &[&genesis, &add_bob, &add_carol, &remove, &epoch]
            )
            .status,
            201
        );
        let head = log.head();
        let next = (head.seq + 1, head.hash);

        let by_editor =
            MembershipEntry::forge(vault, next, add(&dave, Role::View), bob.signer()).unwrap();
        assert_eq!(
            refusal(&append(&mut session, &bob, vault, &[&by_editor])),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&append(&mut session, &alice, vault, &[&by_editor])),
            (403, "forbidden".to_owned())
        );

        let by_removed =
            MembershipEntry::forge(vault, next, add(&dave, Role::View), carol.signer()).unwrap();
        assert_eq!(
            append(&mut session, &carol, vault, &[&by_removed]).status,
            404
        );
        assert_eq!(
            refusal(&append(&mut session, &alice, vault, &[&by_removed])),
            (403, "forbidden".to_owned())
        );

        let fork = MembershipEntry::forge(
            vault,
            (1, genesis.hash()),
            add(&dave, Role::View),
            alice.signer(),
        )
        .unwrap();
        assert_eq!(
            refusal(&append(&mut session, &alice, vault, &[&fork])),
            (409, "conflict".to_owned())
        );

        let gap = MembershipEntry::forge(
            vault,
            (head.seq + 2, head.hash),
            add(&dave, Role::View),
            alice.signer(),
        )
        .unwrap();
        assert_eq!(
            refusal(&append(&mut session, &alice, vault, &[&gap])),
            (409, "conflict".to_owned())
        );

        let other = VaultId([0x6d; 16]);
        let (_, foreign_genesis) = MembershipLog::genesis(other, 1, alice.signer()).unwrap();
        assert_eq!(
            refusal(&append(&mut session, &dave, other, &[&foreign_genesis])),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&append(&mut session, &alice, vault, &[&foreign_genesis])),
            (400, "invalid-request".to_owned())
        );
        let not_genesis = MembershipEntry::forge(
            other,
            (0, [0; 32]),
            MembershipChange::Epoch { epoch: 1 },
            dave.signer(),
        )
        .unwrap();
        assert_eq!(
            refusal(&append(&mut session, &dave, other, &[&not_genesis])),
            (400, "invalid-request".to_owned())
        );
        assert_eq!(read(&mut session, &dave, other, None).status, 404);

        assert_eq!(stored(h), 5);
        assert_eq!(membership_events(h), 1);
    });
}

#[test]
fn after_a_rotation_the_relay_takes_the_new_keys_and_refuses_the_replaced_ones() {
    both(|h| {
        let mut session = h.session();
        let mut alice = Member::new(h, &mut session);
        let bob = Member::new(h, &mut session);
        let vault = VaultId([0x6e; 16]);

        let (_, genesis) = MembershipLog::genesis(vault, 1, alice.signer()).unwrap();
        assert_eq!(append(&mut session, &alice, vault, &[&genesis]).status, 201);
        let next = (1, genesis.hash());
        let replaced =
            MembershipEntry::forge(vault, next, add(&bob, Role::View), alice.signer()).unwrap();

        let replaced_fp = alice.id.fingerprint();
        rotate_keys(&mut session, &mut alice.dev);
        alice.keys = alice.dev.store.identity_keys().unwrap();
        alice.id = Pin::trust_on_first_use(&DirectoryEntry::first(alice.account, &alice.keys))
            .unwrap()
            .1;
        assert_ne!(alice.id.fingerprint(), replaced_fp);

        assert_eq!(
            refusal(&append(&mut session, &alice, vault, &[&replaced])),
            (403, "forbidden".to_owned())
        );
        let current =
            MembershipEntry::forge(vault, next, add(&bob, Role::View), alice.signer()).unwrap();
        assert_eq!(append(&mut session, &alice, vault, &[&current]).status, 201);
        assert_eq!(
            entries(&read(&mut session, &alice, vault, None)),
            [genesis, current]
        );
    });
}

#[test]
fn an_anchored_append_names_the_current_registry_head() {
    both(|h| {
        let mut session = h.session();
        let alice = Member::new(h, &mut session);
        let bob = Member::new(h, &mut session);
        let vault = VaultId([0x67; 16]);
        let (seq, hash) = alice.dev.store.sync_state().unwrap().registry_head();
        let head = IssuerHead { seq, hash };
        let (mut log, genesis) = MembershipLog::genesis_at(vault, 1, alice.signer(), head).unwrap();
        assert_eq!(append(&mut session, &alice, vault, &[&genesis]).status, 201);
        let add_bob = log
            .issue_at(add(&bob, Role::View), alice.signer(), head)
            .unwrap();
        assert_eq!(append(&mut session, &alice, vault, &[&add_bob]).status, 201);
        assert_eq!(append(&mut session, &alice, vault, &[&add_bob]).status, 204);
        let wrong = MembershipEntry::forge_at(
            vault,
            (log.head().seq + 1, log.head().hash),
            add(&bob, Role::Edit),
            alice.signer(),
            IssuerHead {
                seq,
                hash: [0x5a; 32],
            },
        )
        .unwrap();
        assert_eq!(
            refusal(&append(&mut session, &alice, vault, &[&wrong])),
            (409, "conflict".to_owned())
        );
    });
}

#[test]
fn an_anchored_log_refuses_an_entry_without_a_registry_head_and_stays_readable() {
    both(|h| {
        let mut session = h.session();
        let alice = Member::new(h, &mut session);
        let bob = Member::new(h, &mut session);
        let carol = Member::new(h, &mut session);
        let vault = VaultId([0x68; 16]);
        let head_of = |member: &Member| {
            let (seq, hash) = member.dev.store.sync_state().unwrap().registry_head();
            IssuerHead { seq, hash }
        };
        let head = head_of(&alice);
        let (mut log, genesis) = MembershipLog::genesis_at(vault, 1, alice.signer(), head).unwrap();
        let add_bob = log
            .issue_at(add(&bob, Role::Manage), alice.signer(), head)
            .unwrap();
        assert_eq!(
            append(&mut session, &alice, vault, &[&genesis, &add_bob]).status,
            201
        );
        let next = (log.head().seq + 1, log.head().hash);
        for by in [&alice, &bob] {
            let bare =
                MembershipEntry::forge(vault, next, add(&carol, Role::View), by.signer()).unwrap();
            assert_eq!(
                refusal(&append(&mut session, by, vault, &[&bare])),
                (409, "conflict".to_owned())
            );
        }
        let anchored = log
            .issue_at(add(&carol, Role::View), bob.signer(), head_of(&bob))
            .unwrap();
        assert_eq!(append(&mut session, &bob, vault, &[&anchored]).status, 201);
        let all = entries(&read(&mut session, &carol, vault, None));
        let verified = MembershipLog::verify_with_heads(&all, None, |account, head| {
            [&alice, &bob]
                .into_iter()
                .find(|member| member.account == account && head_of(member) == head)
                .map(|member| member.id.clone())
        })
        .unwrap();
        assert_eq!(verified, log);
    });
}

#[test]
fn an_anchored_append_rejects_a_real_earlier_head() {
    both(|h| {
        let mut session = h.session();
        let mut alice = Member::new(h, &mut session);
        let bob = Member::new(h, &mut session);
        let vault = VaultId([0x69; 16]);
        let (ancestor_seq, ancestor_hash) = alice.dev.store.sync_state().unwrap().registry_head();
        let ancestor = IssuerHead {
            seq: ancestor_seq,
            hash: ancestor_hash,
        };
        let (mut log, genesis) =
            MembershipLog::genesis_at(vault, 1, alice.signer(), ancestor).unwrap();
        assert_eq!(append(&mut session, &alice, vault, &[&genesis]).status, 201);

        rotate_keys(&mut session, &mut alice.dev);
        alice.keys = alice.dev.store.identity_keys().unwrap();
        alice.id = Pin::trust_on_first_use(&DirectoryEntry::first(alice.account, &alice.keys))
            .unwrap()
            .1;
        let state = alice.dev.store.sync_state().unwrap();
        let (current_seq, current_hash) = state.registry_head();
        assert!(current_seq > ancestor.seq);
        let named = (ancestor.seq..current_seq)
            .rev()
            .find_map(|seq| {
                state
                    .registry_entry_hash(seq)
                    .map(|hash| IssuerHead { seq, hash })
            })
            .unwrap();
        assert_ne!((named.seq, named.hash), (current_seq, current_hash));

        let earlier = MembershipEntry::forge_at(
            vault,
            (log.head().seq + 1, log.head().hash),
            add(&bob, Role::View),
            alice.signer(),
            named,
        )
        .unwrap();
        let rejected = append(&mut session, &alice, vault, &[&earlier]);
        assert_eq!(rejected.status, 409);
        assert_eq!(refusal(&rejected), (409, "conflict".to_owned()));
        let current = IssuerHead {
            seq: current_seq,
            hash: current_hash,
        };
        let fresh = log
            .issue_at(add(&bob, Role::View), alice.signer(), current)
            .unwrap();
        assert_eq!(append(&mut session, &alice, vault, &[&fresh]).status, 201);
    });
}

#[test]
fn the_audit_log_holds_no_entries_and_maintenance_holds_writes() {
    both(|h| {
        let mut session = h.session();
        let alice = Member::new(h, &mut session);
        let bob = Member::new(h, &mut session);
        let vault = VaultId([0x7e; 16]);

        let (mut log, genesis) = MembershipLog::genesis(vault, 1, alice.signer()).unwrap();
        assert_eq!(append(&mut session, &alice, vault, &[&genesis]).status, 201);

        let add_bob = log.issue(add(&bob, Role::View), alice.signer()).unwrap();
        set_maintenance(h, 1);
        assert_eq!(
            refusal(&append(&mut session, &alice, vault, &[&add_bob])),
            (503, "maintenance".to_owned())
        );
        assert_eq!(
            entries(&read(&mut session, &alice, vault, None)),
            std::slice::from_ref(&genesis)
        );
        set_maintenance(h, 0);
        assert_eq!(append(&mut session, &alice, vault, &[&add_bob]).status, 201);

        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
        let exported =
            h.rt.block_on(export_json_lines(&h.server.state.db, None))
                .unwrap();
        let json = std::str::from_utf8(&exported).unwrap();
        assert!(json.contains("vault.membership.appended"));
        for secret in [
            genesis.to_cbor(),
            add_bob.to_cbor(),
            genesis.hash().to_vec(),
            vault.0.to_vec(),
        ] {
            assert!(!json.contains(&data_encoding::HEXLOWER.encode(&secret)));
        }
    });
}

#[test]
fn a_log_cannot_be_started_for_a_vault_another_account_holds() {
    both(|h| {
        let mut session = h.session();
        let alice = Member::new(h, &mut session);
        let mallory = Member::new(h, &mut session);
        let vault = alice.dev.vault;

        let (_, squat) = MembershipLog::genesis(vault, 1, mallory.signer()).unwrap();
        let refused = append(&mut session, &mallory, vault, &[&squat]);
        assert_eq!(refusal(&refused), (404, "not-found".to_owned()));
        assert_eq!(stored(h), 0);

        let (_, genesis) = MembershipLog::genesis(vault, 1, alice.signer()).unwrap();
        assert_eq!(append(&mut session, &alice, vault, &[&genesis]).status, 201);
    });
}
