use super::membership::{Member, append};
use super::orgs::{
    Identity, add_group_member, bind_group_vault, both, create, create_group, refusal,
    remove_group_member, set_maintenance,
};
use super::*;
use obsidian_keys::{
    ItemKey, MembershipChange, MembershipEntry, MembershipLog, OrgId, Pin, Role, ShareGrant,
    VaultKey,
};
use obsidian_sync::membership::{self, GrantBatch};
use obsidian_sync::org::{self, AccountId, OrgGroupCreateRequest, OrgGroupId};

struct Org {
    id: OrgId,
    group: OrgGroupId,
    vault: VaultId,
}

impl Org {
    fn bound(session: &mut Session<Wire<'_>>, owner: &Member) -> Self {
        let id = OrgId::generate().unwrap();
        assert_eq!(
            create(
                session,
                &owner.dev,
                &Identity::of(owner.account).creation(id, "Acme")
            )
            .status,
            201
        );
        let group = OrgGroupId::generate().unwrap();
        assert_eq!(
            create_group(
                session,
                &owner.dev,
                id,
                &OrgGroupCreateRequest::new(group, "Ops").unwrap()
            )
            .status,
            201
        );
        assert_eq!(
            bind_group_vault(session, &owner.dev, id, group, owner.dev.vault).status,
            204
        );
        Self {
            id,
            group,
            vault: owner.dev.vault,
        }
    }

    fn join(&self, session: &mut Session<Wire<'_>>, owner: &Member, member: &Member) {
        assert_eq!(
            add_group_member(session, &owner.dev, self.id, self.group, member.account).status,
            204
        );
    }
}

fn store(
    session: &mut Session<Wire<'_>>,
    member: &Member,
    vault: VaultId,
    grants: &[&ShareGrant],
) -> HttpResponse {
    let batch = GrantBatch {
        grants: grants.iter().map(|grant| (*grant).clone()).collect(),
    };
    let request = membership::store_grants_request(
        &member.dev.client,
        &member.dev.store,
        vault,
        &batch,
        stamp(),
    )
    .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn read_grant(session: &mut Session<Wire<'_>>, member: &Member, vault: VaultId) -> HttpResponse {
    let request =
        membership::read_grant_request(&member.dev.client, &member.dev.store, vault, stamp())
            .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn pending_reply(
    session: &mut Session<Wire<'_>>,
    caller: &Member,
    org: &Org,
    vault: VaultId,
) -> HttpResponse {
    let request = org::group_vault_pending_request(
        &caller.dev.client,
        &caller.dev.store,
        org.id,
        org.group,
        vault,
        stamp(),
    )
    .unwrap();
    session.send(HttpRequest::from_client(&request)).unwrap()
}

fn pending(session: &mut Session<Wire<'_>>, owner: &Member, org: &Org) -> Vec<AccountId> {
    let reply = pending_reply(session, owner, org, org.vault);
    assert_eq!(reply.status, 200);
    org::OrgGroupPendingMembers::from_cbor(&reply.body)
        .unwrap()
        .members
}

fn sorted(members: &[&Member]) -> Vec<AccountId> {
    let mut accounts: Vec<AccountId> = members.iter().map(|member| member.account).collect();
    accounts.sort_by_key(|account| account.0);
    accounts
}

fn add(member: &Member, role: Role) -> MembershipChange {
    MembershipChange::Add {
        member: member.account,
        role,
    }
}

fn grant_events(h: &Harness) -> usize {
    h.rt.block_on(
        sqlx::query_scalar::<_, String>(
            "SELECT event FROM audit_log WHERE event = 'vault.grants.stored'",
        )
        .fetch_all(&h.server.state.db),
    )
    .unwrap()
    .len()
}

fn opens(
    member: &Member,
    sender: &Member,
    reply: &HttpResponse,
    log: &MembershipLog,
    key: &VaultKey,
) -> Role {
    assert_eq!(reply.status, 200);
    let grant = ShareGrant::from_cbor(&reply.body).unwrap();
    let (opened, role) = grant
        .open_at(member.signer(), &sender.id, log, &log.head())
        .unwrap();
    let item = ItemId([0x42; 16]);
    let wrapped = key
        .wrap_item_key(item, &ItemKey::generate().unwrap())
        .unwrap();
    opened.open_item_key(&wrapped, item).unwrap();
    role
}

fn issue(log: &mut MembershipLog, change: MembershipChange, owner: &Member) -> MembershipEntry {
    log.issue(change, owner.signer()).unwrap()
}

#[test]
fn the_owner_seals_the_vault_key_to_each_group_member_and_each_opens_it() {
    both(|h| {
        let mut session = h.session();
        let alice = Member::new(h, &mut session);
        let bob = Member::new(h, &mut session);
        let carol = Member::new(h, &mut session);
        let org = Org::bound(&mut session, &alice);
        org.join(&mut session, &alice, &bob);
        org.join(&mut session, &alice, &carol);
        assert_eq!(pending(&mut session, &alice, &org), sorted(&[&bob, &carol]));

        let (mut log, genesis) = MembershipLog::genesis(org.vault, 1, alice.signer()).unwrap();
        let add_bob = issue(&mut log, add(&bob, Role::View), &alice);
        let add_carol = issue(&mut log, add(&carol, Role::Edit), &alice);
        assert_eq!(
            append(
                &mut session,
                &alice,
                org.vault,
                &[&genesis, &add_bob, &add_carol]
            )
            .status,
            201
        );
        assert_eq!(pending(&mut session, &alice, &org), sorted(&[&bob, &carol]));

        let key = VaultKey::generate(org.vault, 1).unwrap();
        let to_bob = ShareGrant::seal(&key, Role::View, alice.signer(), &bob.id).unwrap();
        let to_carol = ShareGrant::seal(&key, Role::Edit, alice.signer(), &carol.id).unwrap();
        assert_eq!(
            store(&mut session, &alice, org.vault, &[&to_bob]).status,
            201
        );
        assert_eq!(pending(&mut session, &alice, &org), vec![carol.account]);
        assert_eq!(
            store(&mut session, &alice, org.vault, &[&to_bob, &to_carol]).status,
            201
        );
        assert_eq!(
            store(&mut session, &alice, org.vault, &[&to_bob, &to_carol]).status,
            204
        );
        assert!(pending(&mut session, &alice, &org).is_empty());

        let reply = read_grant(&mut session, &bob, org.vault);
        assert_eq!(opens(&bob, &alice, &reply, &log, &key), Role::View);
        let reply = read_grant(&mut session, &carol, org.vault);
        assert_eq!(opens(&carol, &alice, &reply, &log, &key), Role::Edit);
        assert_eq!(grant_events(h), 2);
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn the_relay_refuses_grants_that_clients_would_refuse() {
    both(|h| {
        let mut session = h.session();
        let alice = Member::new(h, &mut session);
        let bob = Member::new(h, &mut session);
        let carol = Member::new(h, &mut session);
        let dave = Member::new(h, &mut session);
        let org = Org::bound(&mut session, &alice);
        org.join(&mut session, &alice, &bob);
        let key = VaultKey::generate(org.vault, 1).unwrap();
        let to_bob = ShareGrant::seal(&key, Role::View, alice.signer(), &bob.id).unwrap();

        assert_eq!(
            refusal(&store(&mut session, &alice, org.vault, &[&to_bob])),
            (404, "not-found".to_owned())
        );

        let (mut log, genesis) = MembershipLog::genesis(org.vault, 1, alice.signer()).unwrap();
        let add_bob = issue(&mut log, add(&bob, Role::View), &alice);
        let add_carol = issue(&mut log, add(&carol, Role::Edit), &alice);
        assert_eq!(
            append(
                &mut session,
                &alice,
                org.vault,
                &[&genesis, &add_bob, &add_carol]
            )
            .status,
            201
        );

        assert_eq!(
            refusal(&store(&mut session, &alice, org.vault, &[])),
            (400, "invalid-request".to_owned())
        );
        assert_eq!(
            refusal(&store(&mut session, &dave, org.vault, &[&to_bob])),
            (400, "invalid-request".to_owned())
        );
        let from_dave = ShareGrant::seal(&key, Role::View, dave.signer(), &bob.id).unwrap();
        assert_eq!(
            refusal(&store(&mut session, &dave, org.vault, &[&from_dave])),
            (404, "not-found".to_owned())
        );
        let from_carol = ShareGrant::seal(&key, Role::View, carol.signer(), &bob.id).unwrap();
        assert_eq!(
            refusal(&store(&mut session, &carol, org.vault, &[&from_carol])),
            (403, "forbidden".to_owned())
        );
        let raised = ShareGrant::seal(&key, Role::Manage, alice.signer(), &bob.id).unwrap();
        assert_eq!(
            refusal(&store(&mut session, &alice, org.vault, &[&raised])),
            (409, "conflict".to_owned())
        );
        let stale = VaultKey::generate(org.vault, 2).unwrap();
        let early = ShareGrant::seal(&stale, Role::View, alice.signer(), &bob.id).unwrap();
        assert_eq!(
            refusal(&store(&mut session, &alice, org.vault, &[&early])),
            (409, "conflict".to_owned())
        );
        let outsider = ShareGrant::seal(&key, Role::View, alice.signer(), &dave.id).unwrap();
        assert_eq!(
            refusal(&store(&mut session, &alice, org.vault, &[&outsider])),
            (409, "conflict".to_owned())
        );
        let other = VaultKey::generate(VaultId([0x7e; 16]), 1).unwrap();
        let elsewhere = ShareGrant::seal(&other, Role::View, alice.signer(), &bob.id).unwrap();
        assert_eq!(
            refusal(&store(&mut session, &alice, org.vault, &[&elsewhere])),
            (400, "invalid-request".to_owned())
        );
        let unregistered = Identity::of(alice.account);
        let (_, unregistered_id, _) = Pin::trust_on_first_use(&unregistered.entry).unwrap();
        let forged = ShareGrant::seal(
            &key,
            Role::View,
            (&unregistered.keys, &unregistered_id),
            &bob.id,
        )
        .unwrap();
        assert_eq!(
            refusal(&store(&mut session, &alice, org.vault, &[&forged])),
            (403, "forbidden".to_owned())
        );
        let rekeyed_bob = Identity::of(bob.account);
        let (_, misdirected_id, _) = Pin::trust_on_first_use(&rekeyed_bob.entry).unwrap();
        let misdirected =
            ShareGrant::seal(&key, Role::View, alice.signer(), &misdirected_id).unwrap();
        assert_eq!(
            refusal(&store(&mut session, &alice, org.vault, &[&misdirected])),
            (409, "conflict".to_owned())
        );
        assert_eq!(grant_events(h), 0);

        set_maintenance(h, 1);
        assert_eq!(
            refusal(&store(&mut session, &alice, org.vault, &[&to_bob])),
            (503, "maintenance".to_owned())
        );
        set_maintenance(h, 0);
        assert_eq!(
            store(&mut session, &alice, org.vault, &[&to_bob]).status,
            201
        );

        assert_eq!(read_grant(&mut session, &carol, org.vault).status, 404);
        assert_eq!(read_grant(&mut session, &dave, org.vault).status, 404);
        assert_eq!(
            read_grant(&mut session, &bob, VaultId([0x7f; 16])).status,
            404
        );
        assert_eq!(
            refusal(&pending_reply(&mut session, &bob, &org, org.vault)),
            (403, "forbidden".to_owned())
        );
        assert_eq!(
            refusal(&pending_reply(
                &mut session,
                &alice,
                &org,
                VaultId([0x7f; 16])
            )),
            (404, "not-found".to_owned())
        );
        let other_org = Org::bound(&mut session, &dave);
        assert_eq!(
            refusal(&pending_reply(
                &mut session,
                &alice,
                &other_org,
                other_org.vault
            )),
            (403, "forbidden".to_owned())
        );
        h.rt.block_on(verify_chain(&h.server.state.db)).unwrap();
    });
}

#[test]
fn a_removed_member_loses_the_grant_and_the_rest_wait_for_the_next_epoch() {
    both(|h| {
        let mut session = h.session();
        let alice = Member::new(h, &mut session);
        let bob = Member::new(h, &mut session);
        let carol = Member::new(h, &mut session);
        let org = Org::bound(&mut session, &alice);
        org.join(&mut session, &alice, &bob);
        org.join(&mut session, &alice, &carol);

        let (mut log, genesis) = MembershipLog::genesis(org.vault, 1, alice.signer()).unwrap();
        let add_bob = issue(&mut log, add(&bob, Role::Edit), &alice);
        let add_carol = issue(&mut log, add(&carol, Role::View), &alice);
        assert_eq!(
            append(
                &mut session,
                &alice,
                org.vault,
                &[&genesis, &add_bob, &add_carol]
            )
            .status,
            201
        );
        let first = VaultKey::generate(org.vault, 1).unwrap();
        let grants = [
            ShareGrant::seal(&first, Role::Edit, alice.signer(), &bob.id).unwrap(),
            ShareGrant::seal(&first, Role::View, alice.signer(), &carol.id).unwrap(),
        ];
        assert_eq!(
            store(&mut session, &alice, org.vault, &[&grants[0], &grants[1]]).status,
            201
        );

        assert_eq!(
            remove_group_member(&mut session, &alice.dev, org.id, org.group, carol.account).status,
            204
        );
        let remove = issue(
            &mut log,
            MembershipChange::Remove {
                member: carol.account,
            },
            &alice,
        );
        assert_eq!(
            append(&mut session, &alice, org.vault, &[&remove]).status,
            201
        );
        assert_eq!(read_grant(&mut session, &carol, org.vault).status, 404);
        assert_eq!(pending(&mut session, &alice, &org), vec![bob.account]);
        assert_eq!(
            refusal(&store(&mut session, &alice, org.vault, &[&grants[0]])),
            (409, "conflict".to_owned())
        );

        let epoch = issue(&mut log, MembershipChange::Epoch { epoch: 2 }, &alice);
        assert_eq!(
            append(&mut session, &alice, org.vault, &[&epoch]).status,
            201
        );
        assert_eq!(read_grant(&mut session, &bob, org.vault).status, 404);
        assert_eq!(pending(&mut session, &alice, &org), vec![bob.account]);

        let second = VaultKey::generate(org.vault, 2).unwrap();
        let rotated = ShareGrant::seal(&second, Role::Edit, alice.signer(), &bob.id).unwrap();
        assert_eq!(
            store(&mut session, &alice, org.vault, &[&rotated]).status,
            201
        );
        assert!(pending(&mut session, &alice, &org).is_empty());
        let reply = read_grant(&mut session, &bob, org.vault);
        assert_eq!(opens(&bob, &alice, &reply, &log, &second), Role::Edit);
    });
}
