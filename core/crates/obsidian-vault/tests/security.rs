mod support;

use std::collections::BTreeMap;

use obsidian_account::SecretKey;
use obsidian_crypto::Argon2Profile;
use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_vault::{
    AccountCredential, BreachConsent, Check, ItemId, Protection, RecordEdit, Unlock, VaultError,
    VaultId, VaultStore,
};
use support::TempDir;

const PASSWORD: &str = "correct horse battery staple";
const WEAK: &str = "1234";
const SHARED: &str = "letmein-everywhere";
const STRONG: &str = "T7!qvNz2-Rb9#Lw4XeJm";

fn secret_key() -> SecretKey {
    SecretKey::from_bytes([0x24; 16])
}

fn credential(secret_key: &SecretKey) -> AccountCredential<'_> {
    AccountCredential {
        secret_key,
        password: PASSWORD,
    }
}

fn create(path: &std::path::Path, secret_key: &SecretKey) -> VaultStore {
    VaultStore::create(
        path,
        Protection::Account(credential(secret_key), Argon2Profile::Constrained),
    )
    .unwrap()
}

fn login(title: &str, password: &str) -> Item {
    let mut item = Item::new(ItemKind::Login, title).unwrap();
    for (name, kind, value) in [
        ("username", FieldKind::Text, "someone@example.net"),
        ("password", FieldKind::Hidden, password),
        (
            "website",
            FieldKind::Url,
            "https://Shop.Example.net/sign-in",
        ),
    ] {
        item.push(Field::text(name, kind, value).unwrap()).unwrap();
    }
    item
}

fn add(store: &mut VaultStore, vault: VaultId, title: &str, password: &str) -> ItemId {
    store.add_item(vault, login(title, password)).unwrap()
}

fn findings(store: &VaultStore, item: ItemId) -> Vec<(Check, bool)> {
    store
        .security_report()
        .unwrap()
        .entries
        .into_iter()
        .filter(|entry| entry.item == item)
        .flat_map(|entry| entry.findings)
        .map(|finding| (finding.check, finding.dismissed))
        .collect()
}

#[test]
fn the_report_lists_weak_and_reused_passwords_with_what_the_screen_needs() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let weak = add(&mut store, vault, "Shop", WEAK);
    let router = add(&mut store, vault, "Router", SHARED);
    let television = add(&mut store, vault, "Television", SHARED);
    add(&mut store, vault, "Bank", STRONG);

    let report = store.security_report().unwrap();
    assert_eq!(report.checked, 4);
    let entry = report
        .entries
        .iter()
        .find(|entry| entry.item == weak)
        .unwrap();
    assert_eq!(entry.title, "Shop");
    assert_eq!(entry.subtitle, "someone@example.net");
    assert_eq!(entry.host.as_deref(), Some("shop.example.net"));
    assert_eq!(entry.vault_name, store.vault(vault).unwrap().name());
    assert!(entry.editable);
    assert_eq!(
        entry.findings.iter().map(|f| f.check).collect::<Vec<_>>(),
        vec![Check::Weak]
    );
    assert_eq!(entry.findings[0].score, Some(0));
    assert!(entry.shares_password_with.is_empty());

    let shared = report
        .entries
        .iter()
        .find(|entry| entry.item == router)
        .unwrap();
    assert_eq!(shared.shares_password_with, vec![television]);
    assert!(
        report.entries.iter().all(|entry| entry.title != "Bank"),
        "a strong, unique password is not a finding"
    );
}

#[test]
fn a_dismissed_finding_stays_in_the_report_marked_until_it_is_shown_again() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let item = add(&mut store, vault, "NAS admin", WEAK);

    assert_eq!(findings(&store, item), vec![(Check::Weak, false)]);
    store.dismiss_finding(vault, item, Check::Weak).unwrap();
    assert_eq!(findings(&store, item), vec![(Check::Weak, true)]);
    assert!(store.finding_dismissed(vault, item, Check::Weak).unwrap());
    assert!(!store.finding_dismissed(vault, item, Check::Reused).unwrap());
    store.show_finding(vault, item, Check::Weak).unwrap();
    assert_eq!(findings(&store, item), vec![(Check::Weak, false)]);
}

#[test]
fn a_dismissal_survives_a_lock_and_unlock() {
    let directory = TempDir::new();
    let path = directory.path("vault.sqlite");
    let key = secret_key();
    let vault;
    let item;
    {
        let mut store = create(&path, &key);
        vault = store.personal_vault();
        item = add(&mut store, vault, "NAS admin", WEAK);
        store.dismiss_finding(vault, item, Check::Weak).unwrap();
    }
    let store = VaultStore::unlock(&path, Unlock::Account(credential(&key))).unwrap();
    assert!(store.finding_dismissed(vault, item, Check::Weak).unwrap());
}

#[test]
fn a_dismissal_stops_applying_when_the_password_changes() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let item = add(&mut store, vault, "NAS admin", WEAK);
    store.dismiss_finding(vault, item, Check::Weak).unwrap();

    store
        .edit_item(vault, item, RecordEdit::Item(login("NAS admin", "0000")))
        .unwrap();
    assert!(!store.finding_dismissed(vault, item, Check::Weak).unwrap());
    assert_eq!(findings(&store, item), vec![(Check::Weak, false)]);

    store
        .edit_item(vault, item, RecordEdit::Item(login("NAS admin", WEAK)))
        .unwrap();
    assert!(
        store.finding_dismissed(vault, item, Check::Weak).unwrap(),
        "the same password again is the one that was dismissed"
    );
}

#[test]
fn renaming_an_item_keeps_its_dismissal() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let item = add(&mut store, vault, "NAS admin", WEAK);
    store.dismiss_finding(vault, item, Check::Weak).unwrap();
    store
        .edit_item(vault, item, RecordEdit::Item(login("Storage box", WEAK)))
        .unwrap();
    assert!(store.finding_dismissed(vault, item, Check::Weak).unwrap());
}

#[test]
fn each_check_is_dismissed_separately_on_the_same_item() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let one = add(&mut store, vault, "Router", WEAK);
    add(&mut store, vault, "Television", WEAK);

    assert_eq!(
        findings(&store, one),
        vec![(Check::Reused, false), (Check::Weak, false)]
    );
    store.dismiss_finding(vault, one, Check::Weak).unwrap();
    assert_eq!(
        findings(&store, one),
        vec![(Check::Reused, false), (Check::Weak, true)]
    );
}

#[test]
fn dismissing_reuse_on_one_item_leaves_the_rest_of_its_group_untouched() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let router = add(&mut store, vault, "Router", SHARED);
    let television = add(&mut store, vault, "Television", SHARED);
    let camera = add(&mut store, vault, "Camera", SHARED);

    store.dismiss_finding(vault, router, Check::Reused).unwrap();

    assert_eq!(findings(&store, router), vec![(Check::Reused, true)]);
    assert_eq!(findings(&store, television), vec![(Check::Reused, false)]);
    assert_eq!(findings(&store, camera), vec![(Check::Reused, false)]);
    assert!(
        !store
            .finding_dismissed(vault, television, Check::Reused)
            .unwrap()
    );
    let report = store.security_report().unwrap();
    let peers = |item: ItemId| {
        let mut peers = report
            .entries
            .iter()
            .find(|entry| entry.item == item)
            .unwrap()
            .shares_password_with
            .clone();
        peers.sort_unstable_by_key(|peer| peer.0);
        peers
    };
    let mut expected = vec![television, camera];
    expected.sort_unstable_by_key(|peer| peer.0);
    assert_eq!(peers(router), expected);
    assert!(peers(television).contains(&router));
    assert!(peers(camera).contains(&router));
}

#[test]
fn showing_one_finding_again_keeps_the_other_dismissals_on_the_item() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let one = add(&mut store, vault, "Router", WEAK);
    add(&mut store, vault, "Television", WEAK);
    for check in [Check::Breached, Check::Reused, Check::Weak] {
        store.dismiss_finding(vault, one, check).unwrap();
    }

    store.show_finding(vault, one, Check::Weak).unwrap();

    assert_eq!(
        findings(&store, one),
        vec![
            (Check::Breached, true),
            (Check::Reused, true),
            (Check::Weak, false)
        ]
    );
}

#[test]
fn a_password_change_ends_the_reuse_and_breach_dismissals_too() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let router = add(&mut store, vault, "Router", SHARED);
    let television = add(&mut store, vault, "Television", SHARED);
    add(&mut store, vault, "Camera", SHARED);
    for check in [Check::Breached, Check::Reused] {
        store.dismiss_finding(vault, router, check).unwrap();
    }

    store
        .edit_item(vault, router, RecordEdit::Item(login("Router", STRONG)))
        .unwrap();

    for check in [Check::Breached, Check::Reused] {
        assert!(!store.finding_dismissed(vault, router, check).unwrap());
    }
    assert!(findings(&store, router).is_empty());
    assert_eq!(findings(&store, television), vec![(Check::Reused, false)]);

    store
        .edit_item(vault, router, RecordEdit::Item(login("Router", SHARED)))
        .unwrap();
    assert_eq!(
        findings(&store, router),
        vec![(Check::Breached, true), (Check::Reused, true)]
    );
}

#[test]
fn a_breach_dismissal_is_listed_even_though_the_breach_check_has_not_run() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let item = add(&mut store, vault, "Forum", STRONG);

    assert!(findings(&store, item).is_empty());
    store.dismiss_finding(vault, item, Check::Breached).unwrap();
    assert_eq!(findings(&store, item), vec![(Check::Breached, true)]);
}

#[test]
fn an_item_without_a_password_cannot_hold_a_dismissal() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let note = store
        .add_item(vault, Item::new(ItemKind::Note, "Shopping").unwrap())
        .unwrap();
    assert_eq!(
        store.dismiss_finding(vault, note, Check::Weak),
        Err(VaultError::NotFound)
    );
}

#[test]
fn trashed_items_are_not_checked() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let item = add(&mut store, vault, "Shop", WEAK);
    assert_eq!(store.security_report().unwrap().checked, 1);
    store.trash_item(vault, item).unwrap();
    let report = store.security_report().unwrap();
    assert_eq!(report.checked, 0);
    assert!(report.entries.is_empty());
}

#[test]
fn the_breach_lookups_carry_only_hash_prefixes_and_the_padding_header() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let vault = store.personal_vault();
    let item = add(&mut store, vault, "Shop", WEAK);

    let requests = store
        .security_breach_requests("https://breach.example.com")
        .unwrap();
    assert_eq!(store.security_breach_passwords().unwrap(), 1);
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.prefix, "7110E");
    assert_eq!(
        request.url,
        "https://breach.example.com/range/7110E".to_owned()
    );
    assert_eq!(
        request.headers,
        vec![("add-padding".to_owned(), "true".to_owned())]
    );
    for probe in [WEAK, "DA4D09E062AA5E4A390B0A572AC0D2C0220"] {
        assert!(
            !request.url.contains(probe),
            "the lookup must not carry {probe}"
        );
    }

    let found = store
        .security_breach_answer(
            "7110E",
            b"DA4D09E062AA5E4A390B0A572AC0D2C0220:5\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n",
        )
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].item, item);
    assert_eq!(found[0].count, 5);
    assert!(!found[0].dismissed);

    store.dismiss_finding(vault, item, Check::Breached).unwrap();
    let dismissed = store
        .security_breach_answer("7110E", b"DA4D09E062AA5E4A390B0A572AC0D2C0220:5\r\n")
        .unwrap();
    assert!(dismissed[0].dismissed);
}

const BREACH_SOURCE: &str = "https://breaches.example.net";

fn check_breaches(store: &mut VaultStore) {
    let (requests, scan) = store.security_breach_scan(BREACH_SOURCE).unwrap();
    let answers: Vec<_> = requests
        .into_iter()
        .map(|request| {
            let body = match request.prefix.as_str() {
                "5BAA6" => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\r\n",
                "7110E" => "DA4D09E062AA5E4A390B0A572AC0D2C0220:2\r\n",
                _ => "00000000000000000000000000000000000:0\r\n",
            };
            (request.prefix, body.as_bytes().to_vec())
        })
        .collect();
    store
        .cache_breach_answers(scan, &answers, None, || true)
        .unwrap();
}

fn flagged(store: &VaultStore) -> BTreeMap<(VaultId, ItemId), Check> {
    let flagged = store
        .flagged_items()
        .unwrap()
        .into_iter()
        .map(|flagged| ((flagged.vault, flagged.item), flagged.check))
        .collect();
    let (report, coverage) = store.security_report_with_breach_coverage().unwrap();
    let reported: BTreeMap<_, _> = report
        .entries
        .into_iter()
        .filter_map(|entry| {
            let shown = entry
                .findings
                .iter()
                .filter(|finding| !finding.dismissed)
                .map(|finding| finding.check)
                .find(|check| {
                    *check == Check::Reused || (*check == Check::Breached && coverage.is_some())
                })?;
            Some(((entry.vault, entry.item), shown))
        })
        .collect();
    assert_eq!(flagged, reported);
    flagged
}

#[test]
fn the_flagged_items_are_the_reused_and_breached_part_of_the_full_report() {
    let directory = TempDir::new();
    let key = secret_key();
    let mut store = create(&directory.path("vault.sqlite"), &key);
    let personal = store.personal_vault();
    let work = store.create_vault("Work").unwrap();
    let forum = add(&mut store, personal, "Forum", "password");
    let ignored = add(&mut store, personal, "Ignored", WEAK);
    let router = add(&mut store, personal, "Router", SHARED);
    let quiet = add(&mut store, personal, "Quiet", SHARED);
    let trashed = add(&mut store, personal, "Trashed", STRONG);
    add(&mut store, personal, "Weak", "abc");
    let shop = add(&mut store, work, "Shop", "password");
    let camera = add(&mut store, work, "Camera", SHARED);
    add(&mut store, work, "Strong", STRONG);
    store
        .dismiss_finding(personal, ignored, Check::Breached)
        .unwrap();
    store
        .dismiss_finding(personal, quiet, Check::Reused)
        .unwrap();
    store.dismiss_finding(work, shop, Check::Breached).unwrap();
    store.trash_item(personal, trashed).unwrap();
    let reused = BTreeMap::from([
        ((personal, forum), Check::Reused),
        ((personal, router), Check::Reused),
        ((work, shop), Check::Reused),
        ((work, camera), Check::Reused),
    ]);
    assert_eq!(flagged(&store), reused);

    store
        .set_breach_consent(&BreachConsent::On(BREACH_SOURCE.to_owned()))
        .unwrap();
    assert_eq!(flagged(&store), reused);

    check_breaches(&mut store);
    let mut breached = reused.clone();
    breached.insert((personal, forum), Check::Breached);
    assert_eq!(flagged(&store), breached);

    store
        .edit_item(
            personal,
            forum,
            RecordEdit::Item(login("Forum", "another unique passphrase")),
        )
        .unwrap();
    let changed = BTreeMap::from([
        ((personal, router), Check::Reused),
        ((work, camera), Check::Reused),
    ]);
    assert_eq!(flagged(&store), changed);
    store
        .edit_item(personal, router, RecordEdit::Item(login("Router", WEAK)))
        .unwrap();
    let unchecked = BTreeMap::from([
        ((personal, ignored), Check::Reused),
        ((personal, router), Check::Reused),
        ((work, camera), Check::Reused),
    ]);
    assert_eq!(flagged(&store), unchecked);
    check_breaches(&mut store);
    let mut checked = unchecked.clone();
    checked.insert((personal, router), Check::Breached);
    assert_eq!(flagged(&store), checked);

    store
        .set_breach_consent(&BreachConsent::On("https://other.example.net".to_owned()))
        .unwrap();
    assert_eq!(flagged(&store), unchecked);
    for consent in [BreachConsent::Paused, BreachConsent::Off] {
        store.set_breach_consent(&consent).unwrap();
        assert_eq!(flagged(&store), unchecked);
    }
}
