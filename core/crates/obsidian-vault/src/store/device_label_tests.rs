use super::rebase_folder_tests::{pause, pull, reopen, synced};
use super::tests::{fixture, paired_device};
use super::*;
use crate::DeviceLabel;
use crate::model::device_label::MAX_DEVICE_NAME_LEN;
use obsidian_model::MAX_VAULT_UNKNOWN_LEN;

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
    let full = |index: usize| label(&format!("{index:064}"), "2026-12-27");
    let mut devices = Vec::new();
    let error = loop {
        let (device, _) = paired_device(&mut store);
        if let Err(error) = store.set_device_label(device, &full(devices.len())) {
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
    for (index, device) in devices.iter().enumerate() {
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
