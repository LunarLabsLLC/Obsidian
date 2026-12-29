use super::epochs::{lose_key_change_answer, reopen, rotate_keys, rotation};
use super::late_pushes::{arrive, hold_push};
use super::lost_replies::push_without_reply;
use super::*;
use obsidian_vault::VaultIcon;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % sides
    }
}

pub fn everything(device: &Device) -> Vec<String> {
    let mut all = Vec::new();
    for (id, vault) in device.store.vaults() {
        let (name, order, icon) = (vault.name(), vault.order(), vault.icon());
        all.push(format!("{id:?} {name} {order} {icon:?}"));
        for (folder, value) in device.store.folders(id).unwrap() {
            all.push(format!("{folder:?} {} {:?}", value.name(), value.parent()));
        }
        for (item, record) in device.store.items(id).unwrap() {
            all.push(format!(
                "{item:?} {:?} {:?} {:?} {:?} {:?}",
                record.item().to_cbor().unwrap(),
                record.tags(),
                record.folder(),
                record.favourite(),
                record.trashed()
            ));
        }
    }
    all
}

pub fn second_vault(session: &mut Session<Wire<'_>>, a: &mut Device, b: &mut Device) -> VaultId {
    let work = session
        .create_vault(&mut a.client, &mut a.store, "Work")
        .unwrap();
    sync(session, b).unwrap();
    work
}

fn owned(device: &Device, vaults: &[VaultId], item: ItemId) -> Vec<String> {
    vaults
        .iter()
        .filter_map(|vault| Some((vault, device.store.item(*vault, item).ok()?)))
        .map(|(vault, record)| {
            let (title, tags) = (record.item().title(), record.tags());
            format!("{vault:?} {title} {tags:?} {:?}", record.trashed())
        })
        .collect()
}

fn edit_folder(device: &mut Device, folder: ItemId, name: &str, delete: bool) {
    let changed = if delete {
        device.store.delete_folder(device.vault, folder)
    } else {
        device.store.rename_folder(device.vault, folder, name)
    };
    assert!(matches!(
        changed,
        Ok(()) | Err(VaultError::RotationRequired)
    ));
}

const FIELDS: usize = 3;

fn write_field(device: &mut Device, item: ItemId, field: usize, value: usize) {
    let vault = device.vault;
    match field {
        0 => rename(device, item, &format!("value{value}")),
        1 => {
            let tags = RecordEdit::Tags(vec![format!("value{value}")]);
            device.store.edit_item(vault, item, tags).unwrap();
        }
        _ => {
            let favourite = value.is_multiple_of(2);
            device.store.set_favourite(vault, item, favourite).unwrap();
        }
    }
}

fn read_field(device: &Device, item: ItemId, field: usize) -> String {
    let record = device.store.item(device.vault, item).unwrap();
    match field {
        0 => record.item().title().to_owned(),
        1 => format!("{:?}", record.tags()),
        _ => record.favourite().is_some().to_string(),
    }
}

fn both_edit_after_a_lost_answer(
    session: &mut Session<Wire<'_>>,
    [device, other]: [&mut Device; 2],
    item: ItemId,
    dice: &mut Dice,
    context: &str,
) {
    let field = dice.roll(FIELDS);
    let peer_field = (field + 1 + dice.roll(FIELDS - 1)) % FIELDS;
    let sent = dice.roll(4);
    write_field(device, item, field, sent);
    write_field(device, item, peer_field, dice.roll(4));
    push_without_reply(session, device);
    write_field(device, item, field, sent + 1 + dice.roll(3));
    if dice.roll(2) == 0 {
        reopen(device);
    }
    sync(session, other).expect(context);
    write_field(other, item, peer_field, dice.roll(4));
    let later = read_field(device, item, field);
    let elsewhere = read_field(other, item, peer_field);
    sync(session, other).expect(context);
    if dice.roll(3) == 0 {
        rotate_keys(session, other);
    }
    sync(session, device).expect(context);
    assert_eq!(read_field(device, item, field), later, "{context}");
    assert_eq!(read_field(device, item, peer_field), elsewhere, "{context}");
}

fn cross(h: &Harness, seed: u64, actions: usize) {
    let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (mut session, mut a, mut b) = two_devices(h);
    let mut items: Vec<ItemId> = (0..4)
        .map(|n| add_entry(&mut a, &format!("first{n}"), "JBSWY3DPEHPK3PXP"))
        .collect();
    sync(&mut session, &mut a).unwrap();
    let work = second_vault(&mut session, &mut a, &mut b);
    let vaults = [a.vault, work];
    let mut kept = [0, 1].map(|owner| (items[owner], owned(&a, &vaults, items[owner])));
    let mut devices = [a, b];
    let mut deleted = Vec::new();
    let mut waiting = [false; 2];
    let mut late = Vec::new();
    let mut log = Vec::new();
    for step in 0..32 {
        let side = dice.roll(2);
        let action = dice.roll(actions);
        let which = dice.roll(2);
        let (vault, elsewhere) = (vaults[which], vaults[1 - which]);
        let [first, second] = &mut devices;
        let (device, other) = match side {
            0 => (first, second),
            _ => (second, first),
        };
        device.vault = vault;
        let live: Vec<ItemId> = items
            .iter()
            .copied()
            .filter(|item| {
                let record = device.store.item(vault, *item);
                record.is_ok_and(|record| record.trashed().is_none())
            })
            .collect();
        let item = live.get(dice.roll(live.len().max(1))).copied();
        log.push((side, action, which, item));
        let context = format!("seed {seed} {log:?}");
        let (own, expected) = &kept[side];
        assert_eq!(&owned(device, &vaults, *own), expected, "{context}");
        if std::mem::take(&mut waiting[side]) {
            let seals = device.store.rotation_seals(&rotation()).expect(&context);
            session
                .resume_key_rotation(&mut device.client, &mut device.store, &seals)
                .expect(&context);
            continue;
        }
        let mut folders = device.store.folders(vault).unwrap();
        folders.sort_by_key(|(_, folder)| folder.name().to_owned());
        let folder = folders.get(dice.roll(3)).map(|(id, _)| *id);
        let item = item.filter(|item| *item != kept[1 - side].0);
        match (action, item) {
            (0 | 1, Some(item)) => rename(device, item, &format!("title{}", step % 3)),
            (2, Some(item)) => {
                let tags = RecordEdit::Tags(vec![format!("tag{}", step % 3)]);
                device.store.edit_item(vault, item, tags).unwrap();
            }
            (3, Some(item)) => {
                let edit = RecordEdit::Folder(folder);
                device.store.edit_item(vault, item, edit).unwrap();
            }
            (4, Some(item)) if dice.roll(2) == 0 => {
                device.store.trash_item(vault, item).unwrap();
                device.store.delete_forever(vault, item).unwrap();
                deleted.push(item);
            }
            (5, _) => {
                let name = format!("added{step}");
                items.push(add_entry(device, &name, "JBSWY3DPEHPK3PXP"));
            }
            (6, _) => {
                let name = format!("folder{step}");
                device.store.create_folder(vault, &name, None).unwrap();
            }
            (7, _) => {
                if let Some(folder) = folder {
                    let delete = folders.len() > 1 && dice.roll(3) == 0;
                    edit_folder(device, folder, &format!("renamed{step}"), delete);
                }
            }
            (8, _) => {
                let icon = VaultIcon::ALL[dice.roll(VaultIcon::ALL.len())];
                let name = format!("vault{step}");
                device
                    .store
                    .edit_vault(vault, Some(&name), Some(icon))
                    .unwrap();
            }
            (9, _) => {
                session
                    .pull(&mut device.client, &mut device.store)
                    .expect(&context);
                reopen(device);
            }
            (11, _) if !kept[side].1.is_empty() => {
                let own = kept[side].0;
                let home = |vault: &&VaultId| device.store.item(**vault, own).is_ok();
                device.vault = *vaults.iter().find(home).unwrap();
                let record = device.store.item(device.vault, own).unwrap();
                let title = record.item().title().to_owned();
                session
                    .pull(&mut device.client, &mut device.store)
                    .expect(&context);
                rename(device, own, &format!("sent{step}"));
                push_without_reply(&mut session, device);
                if dice.roll(3) == 0 {
                    device.store.trash_item(device.vault, own).unwrap();
                    device.store.delete_forever(device.vault, own).unwrap();
                    deleted.push(own);
                } else {
                    rename(device, own, &title);
                }
                kept[side].1 = owned(device, &vaults, own);
                session
                    .pull(&mut device.client, &mut device.store)
                    .expect(&context);
            }
            (10 | 11, _) => {
                session
                    .pull(&mut device.client, &mut device.store)
                    .expect(&context);
                let (local, sent) = (device.store.sync_state().unwrap(), device.client.state());
                if vaults
                    .iter()
                    .any(|id| local.vault_head(*id) != sent.vault_head(*id))
                {
                    push_without_reply(&mut session, device);
                }
            }
            (12 | 13, _) => {
                sync(&mut session, device).expect(&context);
                rotate_keys(&mut session, device);
            }
            (14, _) => {
                sync(&mut session, device).expect(&context);
                lose_key_change_answer(&mut session, device);
                if dice.roll(2) == 0 {
                    device.store.complete_linked_epoch(rotation()).unwrap();
                    reopen(device);
                } else {
                    waiting[side] = true;
                }
            }
            (15..=18, Some(item)) => {
                let moved = device
                    .store
                    .move_item_to_vault(vault, item, elsewhere, None)
                    .unwrap();
                if moved != item {
                    deleted.push(item);
                    items.push(moved);
                }
            }
            (19, Some(item)) if item != kept[side].0 && !waiting[1 - side] => {
                sync(&mut session, device).expect(&context);
                sync(&mut session, other).expect(&context);
                other.vault = vault;
                if other.store.item(vault, item).is_ok() && device.store.item(vault, item).is_ok() {
                    let pair = [&mut *device, other];
                    both_edit_after_a_lost_answer(&mut session, pair, item, &mut dice, &context);
                }
            }
            (20 | 21, Some(item)) => {
                rename(device, item, &format!("sent{step}"));
                late.push((side, hold_push(&mut session, device)));
                if dice.roll(2) == 0 {
                    rename(device, item, &format!("later{step}"));
                    add_entry(device, &format!("more{step}"), "JBSWY3DPEHPK3PXP");
                }
                if dice.roll(2) == 0 {
                    reopen(device);
                }
                if dice.roll(2) == 0 {
                    session
                        .pull(&mut device.client, &mut device.store)
                        .expect(&context);
                }
            }
            (22 | 23, _) if !late.is_empty() => {
                let (from, held) = late.swap_remove(dice.roll(late.len()));
                let from = if from == side { &*device } else { &*other };
                assert!(arrive(&mut session, from, &held) < 500, "{context}");
            }
            _ => sync(&mut session, device).expect(&context),
        }
        if item == Some(kept[side].0) && matches!(action, 0..=4 | 15..=18 | 20 | 21) {
            kept[side].1 = owned(device, &vaults, kept[side].0);
        }
    }
    let context = format!("seed {seed} {log:?}");
    for (from, held) in late {
        assert!(
            arrive(&mut session, &devices[from], &held) < 500,
            "{context}"
        );
    }
    for side in [0, 1, 0, 1] {
        let device = &mut devices[side];
        if std::mem::take(&mut waiting[side]) {
            let seals = device.store.rotation_seals(&rotation()).expect(&context);
            session
                .resume_key_rotation(&mut device.client, &mut device.store, &seals)
                .expect(&context);
        }
        sync(&mut session, device).expect(&context);
    }
    let [mut a, mut b] = devices;
    assert_eq!(everything(&a), everything(&b), "{context}");
    for (own, expected) in &kept {
        assert_eq!(&owned(&a, &vaults, *own), expected, "{context}");
    }
    for item in items.iter().filter(|item| !deleted.contains(item)) {
        let kept = vaults
            .iter()
            .any(|vault| a.store.item(*vault, *item).is_ok());
        assert!(kept, "{item:?} {context}");
    }
    reopen(&mut a);
    rotate_keys(&mut session, &mut a);
    sync(&mut session, &mut b).expect(&context);
    assert_eq!(everything(&a), everything(&b), "{context}");
}

macro_rules! crossings {
    ($actions:ident: $($name:ident $first:literal),*) => {$(
        #[test]
        fn $name() {
            let h = Harness::sqlite();
            for seed in 0..SEEDS {
                cross(&h, $first + seed, $actions);
            }
        }
    )*};
}

const SEEDS: u64 = 4;
const ANSWERS_LOST: usize = 20;
const PUSHES_LATE: usize = 24;

crossings!(ANSWERS_LOST:
    lost_answers_edits_and_key_changes_cross_without_a_refusal_a 5005,
    lost_answers_edits_and_key_changes_cross_without_a_refusal_b 5009,
    lost_answers_edits_and_key_changes_cross_without_a_refusal_c 5013,
    lost_answers_edits_and_key_changes_cross_without_a_refusal_d 5017
);

crossings!(PUSHES_LATE:
    late_pushes_edits_and_key_changes_cross_without_a_refusal_a 6001,
    late_pushes_edits_and_key_changes_cross_without_a_refusal_b 6005
);

#[test]
fn lost_answers_edits_and_key_changes_cross_without_a_refusal_on_postgres() {
    if let Some(h) = Harness::postgres() {
        for seed in 0..SEEDS {
            cross(&h, 5013 + seed, ANSWERS_LOST);
        }
    }
}

#[test]
fn late_pushes_edits_and_key_changes_cross_without_a_refusal_on_postgres() {
    if let Some(h) = Harness::postgres() {
        for seed in 0..SEEDS {
            cross(&h, 6009 + seed, PUSHES_LATE);
        }
    }
}

type Return = fn(&mut VaultStore, (VaultId, ItemId), VaultId);

#[test]
fn an_item_that_returns_to_its_vault_after_an_own_key_change_meets_another_one() {
    let returns: [Return; 2] = [
        |store, (work, item), vault| {
            let back = store.move_item_to_vault(work, item, vault, None).unwrap();
            assert_eq!(back, item);
        },
        |store, (work, _), _| store.empty_vault(work, true).unwrap(),
    ];
    for back in returns {
        let h = Harness::sqlite();
        let (mut session, mut a, mut b) = two_devices(&h);
        let item = add_entry(&mut a, "moved", "JBSWY3DPEHPK3PXP");
        sync(&mut session, &mut a).unwrap();
        let work = second_vault(&mut session, &mut a, &mut b);
        let vault = a.vault;
        let moved = a.store.move_item_to_vault(vault, item, work, None).unwrap();
        assert_eq!(moved, item);
        sync(&mut session, &mut a).unwrap();
        sync(&mut session, &mut b).unwrap();
        lose_key_change_answer(&mut session, &mut a);
        a.store.complete_linked_epoch(rotation()).unwrap();
        reopen(&mut a);
        back(&mut a.store, (work, item), vault);
        sync(&mut session, &mut b).unwrap();
        rotate_keys(&mut session, &mut b);
        assert_eq!(sync(&mut session, &mut a), Ok(()));
        assert!(a.store.item(vault, item).is_ok());
        sync(&mut session, &mut b).unwrap();
        assert_eq!(everything(&a), everything(&b));
    }
}

#[test]
fn an_edit_made_elsewhere_on_top_of_a_sent_one_survives_a_later_local_edit() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    rename(&mut a, item, "sent");
    push_without_reply(&mut session, &mut a);
    let later = RecordEdit::Tags(vec!["later".to_owned()]);
    a.store.edit_item(a.vault, item, later).unwrap();
    sync(&mut session, &mut b).unwrap();
    b.store.set_favourite(b.vault, item, true).unwrap();
    sync(&mut session, &mut b).unwrap();
    sync(&mut session, &mut a).unwrap();
    let record = a.store.item(a.vault, item).unwrap();
    assert_eq!(record.item().title(), "sent");
    assert_eq!(record.tags(), ["later"]);
    assert!(record.favourite().is_some());
}

#[test]
fn a_sent_edit_is_not_written_again_after_a_key_change() {
    let h = Harness::sqlite();
    let (mut session, mut a, mut b) = two_devices(&h);
    let item = add_entry(&mut a, "first", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut a).unwrap();
    rename(&mut a, item, "sent");
    push_without_reply(&mut session, &mut a);
    add_entry(&mut a, "unsent", "JBSWY3DPEHPK3PXP");
    sync(&mut session, &mut b).unwrap();
    rotate_keys(&mut session, &mut b);
    session.pull(&mut a.client, &mut a.store).unwrap();
    let version = |device: &Device| {
        let state = device.store.sync_state().unwrap();
        let (_, records) = state.vault_snapshot(device.vault).unwrap();
        let record = records.into_iter().find(|record| record.item == item);
        record.unwrap().version
    };
    assert_eq!(version(&a), version(&b));
}
