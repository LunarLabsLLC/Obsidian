mod support;

use obsidian_account::{ACCOUNT_ID_LEN, AccountId, SecretKey};
use obsidian_crypto::Argon2Profile;
use obsidian_keys::{
    DEFAULT_WAITING_PERIOD_SECS, DirectoryEntry, EmergencyGrant, EmergencyGrantId, IdentityKeys,
    Pin, VerifiedIdentity,
};
use obsidian_model::ID_LEN;
use obsidian_vault::{AccountCredential, Protection, VaultError, VaultId, VaultStore};
use support::TempDir;

fn verified(account: AccountId, keys: &IdentityKeys) -> VerifiedIdentity {
    Pin::trust_on_first_use(&DirectoryEntry::first(account, keys))
        .unwrap()
        .1
}

#[test]
fn an_emergency_grant_seals_only_the_chosen_vaults_to_the_contact() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let secret_key = SecretKey::from_bytes([0x43; 16]);
    let mut store = VaultStore::create(
        &path,
        Protection::Account(
            AccountCredential {
                secret_key: &secret_key,
                password: "correct horse battery staple",
            },
            Argon2Profile::Constrained,
        ),
    )
    .unwrap();
    let work = store.create_vault("Work").unwrap();
    store.create_vault("Private").unwrap();
    let account = VaultStore::account_id(&path).unwrap().unwrap();
    let owner = verified(account, &store.identity_keys().unwrap());
    let contact_keys = IdentityKeys::generate().unwrap();
    let contact = verified(AccountId([0x77; ACCOUNT_ID_LEN]), &contact_keys);
    let id = EmergencyGrantId([0x11; ID_LEN]);

    let grant = store
        .seal_emergency_grant(
            id,
            &[work, store.personal_vault()],
            DEFAULT_WAITING_PERIOD_SECS,
            &owner,
            &contact,
        )
        .unwrap();
    let decoded = EmergencyGrant::from_cbor(&grant.to_cbor()).unwrap();
    assert_eq!(decoded, grant);
    assert_eq!(
        (decoded.id(), decoded.owner(), decoded.contact()),
        (id, account, contact.account())
    );
    assert_eq!(decoded.waiting_period_secs(), DEFAULT_WAITING_PERIOD_SECS);
    let anchor = decoded.registry_anchor();
    assert_eq!(
        (anchor.seq, anchor.hash),
        store.sync_state().unwrap().registry_head()
    );
    let mut chosen = vec![work, store.personal_vault()];
    chosen.sort();
    let opened: Vec<VaultId> = decoded
        .open((&contact_keys, &contact), &owner)
        .unwrap()
        .iter()
        .map(|key| key.vault())
        .collect();
    assert_eq!(opened, chosen);
    assert!(decoded.open((&contact_keys, &contact), &contact).is_err());

    assert_eq!(
        store
            .seal_emergency_grant(
                id,
                &[VaultId([0x99; ID_LEN])],
                DEFAULT_WAITING_PERIOD_SECS,
                &owner,
                &contact,
            )
            .err(),
        Some(VaultError::NotFound)
    );
    assert!(
        store
            .seal_emergency_grant(id, &[work], DEFAULT_WAITING_PERIOD_SECS, &contact, &owner)
            .is_err()
    );
}
