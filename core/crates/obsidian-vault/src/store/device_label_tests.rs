use super::rebase_folder_tests::{pause, pull, reopen, synced};
use super::tests::{fixture, paired_device};
use super::*;
use crate::DeviceLabel;
use crate::model::device_label::MAX_DEVICE_NAME_LEN;
use obsidian_model::{MAX_VAULT_UNKNOWN_LEN, date_of};

const PASSWORD: &[u8] = b"correct horse battery";

fn create(path: &std::path::Path) -> VaultStore {
    VaultStore::create(
        path,
        Protection::Password(PASSWORD, Argon2Profile::Constrained),
    )
    .unwrap()
}

fn label(name: &str, added_on: &str) -> DeviceLabel {
    let given = |text: &str| (!text.is_empty()).then(|| text.to_owned());
    DeviceLabel {
        name: given(name),
        added_on: given(added_on),
    }
}

fn revoke(store: &mut VaultStore, device: DeviceId) {
    let rotation = Rotation {
        recovery: RotationRecovery::None,
        device_key: None,
        password: Some(RotationPassword::Current(PASSWORD)),
    };
    store
        .revoke_device(device, Unlock::Password(PASSWORD), rotation)
        .unwrap();
    store
        .confirm_recovery_key_with(Unlock::Password(PASSWORD))
        .unwrap();
}

fn metadata(store: &VaultStore) -> Vec<u8> {
    let personal = store.vault(store.personal_vault()).unwrap();
    personal.meta_to_cbor().to_vec()
}

fn stored(store: &VaultStore, device: DeviceId) -> bool {
    let personal = store.vault(store.personal_vault()).unwrap();
    personal.device_label(device).is_some()
}

fn full(index: u8) -> DeviceLabel {
    label(&format!("{index:064}"), "2026-12-27")
}

fn plant_full(store: &mut VaultStore, devices: &[DeviceId]) {
    for (index, device) in (0..).zip(devices) {
        plant(store, *device, &full(index).to_text().unwrap().unwrap());
    }
}

fn strangers<const N: usize>() -> [DeviceId; N] {
    std::array::from_fn(|index| DeviceId([0xff - index as u8; crate::ID_LEN]))
}

fn plant(store: &mut VaultStore, device: DeviceId, text: &str) {
    let personal = store.personal_vault();
    let vault = store.vaults[&personal].vault.clone();
    let key = format!("device.{}", data_encoding::HEXLOWER.encode(&device.0));
    let unknown = vault.unknown().with_text(&key, Some(text)).unwrap();
    store
        .apply(vec![Change::Vault(personal, vault.with_unknown(unknown))])
        .unwrap();
}

#[test]
fn a_label_is_written_only_on_request_and_read_back_after_a_restart() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let this = store.device_id();
    let (other, _) = paired_device(&mut store);
    let untouched = metadata(&store);
    assert_eq!(untouched, b"\xa2\x64name\x68Personal\x65order\x00");
    assert_eq!(store.device_label(this), DeviceLabel::default());

    let named = label("Luna's iPhone", "2026-12-27");
    store.set_device_label(this, &named).unwrap();
    store.set_device_label(other, &label("Büro", "")).unwrap();
    let written = metadata(&store);
    let holds = |text: &[u8]| written.windows(text.len()).any(|part| part == text);
    assert!(holds(b"\x78\x202026-12-27 Luna's iPhone        "));
    assert!(holds("\x78\x20- Büro                         ".as_bytes()));
    drop(store);

    let mut store = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(store.device_label(this), named);
    assert_eq!(store.device_label(other), label("Büro", ""));
    let renamed = DeviceLabel {
        name: Some("Work phone".to_owned()),
        ..store.device_label(this)
    };
    store.set_device_label(this, &renamed).unwrap();
    assert_eq!(store.device_label(this), label("Work phone", "2026-12-27"));
    store
        .set_device_label(this, &label("", "2026-12-27"))
        .unwrap();
    assert_eq!(store.device_label(this), label("", "2026-12-27"));
    for device in [this, other] {
        store
            .set_device_label(device, &DeviceLabel::default())
            .unwrap();
    }
    assert_eq!(metadata(&store), untouched);
    let stranger = DeviceId([7; 16]);
    assert_eq!(store.device_label(stranger), DeviceLabel::default());
    assert_eq!(
        store.set_device_label(stranger, &named),
        Err(VaultError::NotFound)
    );
}

#[test]
fn hostile_and_long_names_are_cleaned_when_written_and_when_read() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let this = store.device_id();
    let family = "👩\u{200d}💻 laptop";
    let long = "é".repeat(MAX_DEVICE_NAME_LEN);
    let cut = "é".repeat(MAX_DEVICE_NAME_LEN / 2);
    for (given, kept) in [
        ("  Luna's iPhone ", "Luna's iPhone"),
        ("Pho\u{202e}ne\u{2066}", "Phone"),
        ("Pho\u{200b}n\u{61c}e", "Phone"),
        ("\u{1b}[31mPhone\r\n", "[31mPhone"),
        ("Pho\u{0}ne\u{7}\u{9b}x", "Pho ne  x"),
        (family, family),
        (&long, &cut),
        ("Pho\u{E0070}\u{E0001}ne\u{E007F}", "Phone"),
        ("Pho\u{206A}n\u{206F}e", "Phone"),
        ("\u{FFF9}Pho\u{FFFA}ne\u{FFFB}", "Phone"),
        ("\u{2800} Pho\u{2800}ne \u{2800}", "Phone"),
        ("❤\u{FE0F}", "❤\u{FE0F}"),
    ] {
        store.set_device_label(this, &label(given, "")).unwrap();
        assert_eq!(store.device_label(this), label(kept, ""), "{given:?}");
        plant(&mut store, this, &format!("2026-12-27 {given}"));
        assert_eq!(store.device_label(this), label(kept, "2026-12-27"));
    }
    let kept = store.device_label(this);
    for refused in [
        label(" ", ""),
        label("\u{202e}\u{200b}", ""),
        label("\u{2800}\u{E0061}\u{206A}\u{FFF9}", ""),
        label("\u{FE0F}", ""),
        label("\u{FE0F}\u{200D}\u{FE0E} \u{180B}", ""),
        label("\u{E0100}\u{17B4}\u{1D173}", ""),
        label("\n", "2026-12-27"),
        label("Phone", "2026-02-30"),
        label("Phone", "27.12.2026"),
        label("Phone", "2026-12-27\u{202e}"),
    ] {
        assert_eq!(
            store.set_device_label(this, &refused),
            Err(VaultError::InvalidField),
            "{refused:?}"
        );
        assert_eq!(store.device_label(this), kept);
    }
    for (planted, read) in [
        ("", label("", "")),
        ("2026-13-01 Phone", label("Phone", "")),
        ("2026-12-27", label("", "2026-12-27")),
        ("- \u{202e}", label("", "")),
        ("2026-12-27 \u{FE0F}", label("", "2026-12-27")),
    ] {
        plant(&mut store, this, planted);
        assert_eq!(store.device_label(this), read, "{planted:?}");
    }
}

#[test]
fn the_stored_length_only_shows_a_step_of_32_bytes() {
    let lengths: BTreeSet<_> = (1..=MAX_DEVICE_NAME_LEN)
        .map(|length| {
            let text = label(&"x".repeat(length), "2026-12-27").to_text();
            text.unwrap().unwrap().len()
        })
        .collect();
    assert_eq!(lengths, [32, 64, 96].into());
}

#[test]
fn two_devices_that_write_at_once_keep_both_names_and_the_newer_change() {
    for local_last in [true, false] {
        let fixture = fixture();
        let (mut synced, ctx) = synced(&fixture.path);
        let id = ctx.id;
        let [this, peer] = [&synced.store, &synced.remote].map(VaultStore::device_id);
        let local = |store: &mut VaultStore| {
            store.set_device_label(this, &label("Mac", "")).unwrap();
            store
                .set_device_label(peer, &label("Named here", ""))
                .unwrap();
        };
        if !local_last {
            local(&mut synced.store);
            pause();
        }
        let phone = label("Phone", "2026-12-27");
        synced.remote.set_device_label(peer, &phone).unwrap();
        synced.remote.set_account_name(Some("Mara Demo")).unwrap();
        pause();
        if local_last {
            local(&mut synced.store);
        }
        assert_eq!(pull(&mut synced, id, 0), Ok(()));
        reopen(&mut synced, &fixture.path);
        let store = &synced.store;
        assert_eq!(store.device_label(this), label("Mac", ""));
        let newer = if local_last {
            label("Named here", "")
        } else {
            phone
        };
        assert_eq!(store.device_label(peer), newer);
        assert_eq!(store.account_name(), Some("Mara Demo"));
    }
}

#[test]
fn a_removed_device_keeps_its_name_until_the_space_is_needed() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let mut devices = Vec::new();
    let error = loop {
        let (device, _) = paired_device(&mut store);
        if let Err(error) = store.set_device_label(device, &full(devices.len() as u8)) {
            break error;
        }
        devices.push(device);
    };
    assert_eq!(error, VaultError::TooLarge);
    assert_eq!(devices.len(), 27);
    let before = metadata(&store);
    let this = store.device_id();
    assert_eq!(
        store.set_device_label(this, &full(99)),
        Err(VaultError::TooLarge)
    );
    assert_eq!(metadata(&store), before);

    revoke(&mut store, devices[5]);
    revoke(&mut store, devices[2]);
    for (index, device) in (0..).zip(&devices) {
        assert_eq!(store.device_label(*device), full(index));
    }
    store.set_device_label(this, &full(99)).unwrap();
    assert_eq!(store.device_label(this), full(99));
    assert_eq!(store.device_label(devices[5]), DeviceLabel::default());
    assert_eq!(store.device_label(devices[2]), full(2));
    store
        .set_device_label(devices[2], &DeviceLabel::default())
        .unwrap();
    assert_eq!(store.device_label(devices[2]), DeviceLabel::default());

    store.set_account_name(Some(&"x".repeat(256))).unwrap();
    store
        .edit_vault(store.personal_vault(), None, Some(VaultIcon::Briefcase))
        .unwrap();
    let personal = store.vault(store.personal_vault()).unwrap();
    assert!(personal.unknown().to_cbor().len() <= MAX_VAULT_UNKNOWN_LEN);
    store
        .set_device_label(store.active_devices()[0], &label("x", ""))
        .unwrap();
    drop(store);
    let store = VaultStore::unlock(&fixture.path, Unlock::Password(PASSWORD)).unwrap();
    assert_eq!(store.account_name(), Some("x".repeat(256).as_str()));
}

#[test]
fn a_backup_carries_no_device_names() {
    let source = fixture();
    let mut store = create(&source.path);
    let this = store.device_id();
    store
        .set_device_label(this, &label("Phone", "2026-12-27"))
        .unwrap();
    store.set_account_name(Some("Mara Demo")).unwrap();
    let sealed = store.backup_contents().unwrap().to_cbor().unwrap();
    let holds = |text: &[u8]| sealed.windows(text.len()).any(|part| part == text);
    assert!(holds(b"Mara Demo"));
    for text in ["device.", "Phone", "2026-12-27"] {
        assert!(!holds(text.as_bytes()), "{text}");
    }
    let bytes = store
        .create_backup(crate::BackupProtection::Password(PASSWORD), None)
        .unwrap();
    let contents = crate::BackupFile::from_bytes(&bytes)
        .unwrap()
        .open(crate::BackupUnlock::Password(PASSWORD))
        .unwrap();
    store.restore_backup(&contents).unwrap();
    assert_eq!(store.device_label(this), label("Phone", "2026-12-27"));

    let target = fixture();
    let mut fresh = create(&target.path);
    fresh.restore_backup(&contents).unwrap();
    assert_eq!(fresh.account_name(), Some("Mara Demo"));
    assert_eq!(
        metadata(&fresh),
        b"\xa3\x64name\x68Personal\x65order\x00\x6caccount_name\x69Mara Demo"
    );
}

#[test]
fn the_name_of_the_newest_id_is_shown_and_setting_it_clears_the_older_ones() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let old = store.device_id();
    store.set_device_label(old, &label("Old", "")).unwrap();
    let (other, _) = paired_device(&mut store);
    revoke(&mut store, other);
    let new = store.device_id();
    assert_ne!(new, old);
    for id in [old, new] {
        assert_eq!(store.device_label(id), label("Old", ""));
    }
    store.set_device_label(old, &label("New", "")).unwrap();
    assert!(!stored(&store, old));
    plant(&mut store, old, "- Renamed by a peer");
    for id in [old, new] {
        assert_eq!(store.device_label(id), label("New", ""));
    }
    store.set_device_label(new, &label("Again", "")).unwrap();
    assert!(!stored(&store, old));
    assert_eq!(store.device_label(old), label("Again", ""));
    store
        .set_device_label(new, &DeviceLabel::default())
        .unwrap();
    assert_eq!(store.device_label(old), DeviceLabel::default());
}

#[test]
fn names_of_unknown_devices_make_room_before_those_of_removed_ones() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let (removed, _) = paired_device(&mut store);
    revoke(&mut store, removed);
    let unknown = strangers::<26>();
    plant_full(&mut store, &unknown);
    plant_full(&mut store, &[removed]);
    let (other, _) = paired_device(&mut store);
    store.set_device_label(other, &full(98)).unwrap();
    let left = unknown.iter().filter(|id| stored(&store, **id)).count();
    assert_eq!(left, 25);
    assert_eq!(store.device_label(removed), full(0));
}

#[test]
fn a_leftover_name_of_an_older_id_makes_room_before_any_shown_name() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let old = store.device_id();
    let (removed, _) = paired_device(&mut store);
    revoke(&mut store, removed);
    let mut devices = vec![store.device_id(), removed];
    devices.extend(std::iter::repeat_with(|| paired_device(&mut store).0).take(25));
    plant_full(&mut store, &devices);
    plant(&mut store, old, &full(99).to_text().unwrap().unwrap());
    store.set_account_name(Some(&"x".repeat(256))).unwrap();
    assert!(!stored(&store, old));
    for (index, device) in (0..).zip(devices) {
        assert_eq!(store.device_label(device), full(index));
    }
}

#[test]
fn an_account_name_or_icon_takes_the_room_of_device_names() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let personal = store.personal_vault();
    let devices: [_; 29] = std::array::from_fn(|_| paired_device(&mut store).0);
    plant_full(&mut store, &devices);
    let left = |store: &VaultStore| devices.iter().filter(|id| stored(store, **id)).count();
    let refused = store.set_device_label(devices[0], &full(99));
    assert_eq!(refused, Err(VaultError::TooLarge));
    assert_eq!(left(&store), 29);

    let name = "x".repeat(256);
    let source = super::tests::fixture();
    let mut saved = create(&source.path);
    saved.set_account_name(Some(&name)).unwrap();
    let backup = saved.backup_contents().unwrap();
    store.restore_backup(&backup).unwrap();
    assert_eq!(store.account_name(), Some(name.as_str()));
    assert_eq!(left(&store), 27);

    store.set_account_name(None).unwrap();
    plant_full(&mut store, &devices);
    store.set_account_name(Some(&name)).unwrap();
    assert_eq!(store.account_name(), Some(name.as_str()));
    assert_eq!(left(&store), 27);

    let filler = "x".repeat(MAX_VAULT_UNKNOWN_LEN - 271 - 27 * 137 - 3 - 7);
    let vault = store.vaults[&personal].vault.clone();
    let unknown = vault.unknown().with_text("filler", Some(&filler)).unwrap();
    store
        .apply(vec![Change::Vault(personal, vault.with_unknown(unknown))])
        .unwrap();
    store
        .edit_vault(personal, None, Some(VaultIcon::Briefcase))
        .unwrap();
    assert_eq!(store.vault_icon(personal), VaultIcon::Briefcase);
    assert_eq!(store.account_name(), Some(name.as_str()));
    assert_eq!(left(&store), 26);
}

#[test]
fn a_merge_that_runs_out_of_room_drops_only_names_nobody_sees() {
    for local_last in [true, false] {
        let fixture = fixture();
        let (mut synced, ctx) = synced(&fixture.path);
        let id = ctx.id;
        let unknown = strangers::<26>();
        plant_full(&mut synced.remote, &unknown);
        assert_eq!(pull(&mut synced, id, 0), Ok(()));
        let this = synced.store.device_id();
        let name = "x".repeat(256);
        let local = |store: &mut VaultStore| {
            store.set_device_label(this, &full(50)).unwrap();
            store.set_account_name(Some(&name)).unwrap();
        };
        if !local_last {
            local(&mut synced.store);
            pause();
        }
        let (joined, _) = paired_device(&mut synced.remote);
        synced.remote.set_device_label(joined, &full(51)).unwrap();
        synced
            .remote
            .edit_vault(id, None, Some(VaultIcon::Briefcase))
            .unwrap();
        pause();
        if local_last {
            local(&mut synced.store);
        }
        assert_eq!(pull(&mut synced, id, 1), Ok(()));
        reopen(&mut synced, &fixture.path);
        let store = &synced.store;
        assert_eq!(store.device_label(this), full(50));
        assert_eq!(store.device_label(joined), full(51));
        assert_eq!(store.account_name(), Some(name.as_str()));
        assert_eq!(store.vault_icon(id), VaultIcon::Briefcase);
        let left = unknown.iter().filter(|id| stored(store, **id)).count();
        assert_eq!(left, 25);
    }
}

fn settle(store: &mut VaultStore, name: &str, offset: Option<i32>) -> DeviceNaming {
    store.settle_device_labels(Some(name), offset).unwrap()
}

#[test]
fn a_device_alone_on_the_account_names_itself_and_dates_only_a_new_entry() {
    for offset in [Some(0), Some(14 * 3600), Some(-14 * 3600), None] {
        let fixture = fixture();
        let mut store = create(&fixture.path);
        let untouched = metadata(&store);
        let unnamed = store.settle_device_labels(None, offset);
        assert_eq!(unnamed, Ok(DeviceNaming::NotNamedYet));
        let unusable = settle(&mut store, "\u{202e} \u{2800}", offset);
        assert_eq!(unusable, DeviceNaming::NotNamedYet);
        assert_eq!(metadata(&store), untouched);
        let named = settle(&mut store, " Kestrel\u{202e} desk ", offset);
        assert_eq!(named, DeviceNaming::Named);
        let now = store.unix_now().cast_signed();
        let today = offset.map(|offset| date_of(now + i64::from(offset)));
        let added_on = today.unwrap_or_default();
        let this = store.device_id();
        assert_eq!(store.device_label(this), label("Kestrel desk", &added_on));
    }
}

#[test]
fn a_device_beside_others_waits_until_older_versions_are_shut_out_anyway() {
    for by_label in [true, false] {
        let fixture = fixture();
        let mut store = create(&fixture.path);
        let this = store.device_id();
        let (other, _) = paired_device(&mut store);
        let untouched = metadata(&store);
        for offset in [Some(0), None] {
            let waiting = settle(&mut store, "Kestrel desk", offset);
            assert_eq!(waiting, DeviceNaming::NotNamedYet);
        }
        assert_eq!(metadata(&store), untouched);
        if by_label {
            store.set_device_label(other, &label("Phone", "")).unwrap();
        } else {
            store.set_account_name(Some("Mara Demo")).unwrap();
        }
        let named = settle(&mut store, "Kestrel desk", None);
        assert_eq!(named, DeviceNaming::Named);
        assert_eq!(store.device_label(this), label("Kestrel desk", ""));
    }
}

#[test]
fn a_chosen_name_and_its_date_stay_also_after_the_device_gets_a_new_id() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let old = store.device_id();
    let chosen = label("Chosen", "2019-03-04");
    store.set_device_label(old, &chosen).unwrap();
    let (other, _) = paired_device(&mut store);
    revoke(&mut store, other);
    let new = store.device_id();
    assert_ne!(new, old);
    let before = metadata(&store);
    for offset in [Some(0), None] {
        let named = settle(&mut store, "Kestrel desk", offset);
        assert_eq!(named, DeviceNaming::Named);
    }
    assert_eq!(metadata(&store), before);
    assert_eq!(store.device_label(new), chosen);

    store
        .set_device_label(new, &label("", "2019-03-04"))
        .unwrap();
    assert_eq!(settle(&mut store, "Desk", Some(0)), DeviceNaming::Named);
    assert_eq!(store.device_label(new), label("Desk", "2019-03-04"));
}

#[test]
fn names_of_removed_devices_go_in_a_later_commit_and_unknown_ones_stay() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let [removed, kept] = std::array::from_fn(|_| paired_device(&mut store).0);
    let [unknown] = strangers();
    plant_full(&mut store, &[removed, kept, unknown]);
    revoke(&mut store, removed);
    assert_eq!(store.device_label(removed), full(0));
    let unnamed = store.settle_device_labels(None, None);
    assert_eq!(unnamed, Ok(DeviceNaming::NotNamedYet));
    let left = [removed, kept, unknown].map(|device| stored(&store, device));
    assert_eq!(left, [false, true, true]);
    let settled = metadata(&store);
    store.settle_device_labels(None, None).unwrap();
    assert_eq!(metadata(&store), settled);
}

#[test]
fn a_device_without_room_for_its_name_stays_unnamed_and_changes_nothing() {
    let fixture = fixture();
    let mut store = create(&fixture.path);
    let devices: [_; 27] = std::array::from_fn(|_| paired_device(&mut store).0);
    plant_full(&mut store, &devices);
    let before = metadata(&store);
    let name = "x".repeat(MAX_DEVICE_NAME_LEN);
    assert_eq!(
        settle(&mut store, &name, Some(0)),
        DeviceNaming::NotNamedYet
    );
    assert_eq!(metadata(&store), before);
    revoke(&mut store, devices[3]);
    assert_eq!(settle(&mut store, &name, Some(0)), DeviceNaming::Named);
    assert!(!stored(&store, devices[3]));
}
