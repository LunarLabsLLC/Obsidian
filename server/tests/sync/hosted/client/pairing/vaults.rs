use super::*;

fn a_new_device_joins_with(vaults: usize) {
    everywhere(|place| {
        let store = &place.phone.store;
        for count in store.vaults().unwrap().len()..vaults {
            let name = format!("Vault {count}");
            let wire = place.wire.clone();
            let vault_id = store.create_vault(name.clone(), Some(wire)).unwrap();
            store
                .save_login(LoginInput {
                    vault_id,
                    item_id: None,
                    title: name,
                    username: String::new(),
                    password: None,
                    website: String::new(),
                    note: String::new(),
                    opened: None,
                })
                .unwrap();
            store.sync_now(place.wire.clone()).unwrap();
            place.rest();
        }
        assert_eq!(store.vaults().unwrap().len(), vaults);

        let offer = place.checked();
        let resting = place.clone();
        let unlimited = place.between(move |wire, request| {
            if path(wire, &request).contains("/snapshot") {
                resting.rest();
            }
            wire.send(request)
        });
        let joined = place.accept_over(&offer, unlimited).unwrap();
        assert_eq!(joined.vault_ids(), place.phone.vault_ids());
        assert_eq!(place.titles(&joined), place.titles(&place.phone));
        assert_eq!(place.titles(&joined).len(), vaults - 1);
    });
}

#[test]
fn a_new_device_joins_with_16_vaults() {
    a_new_device_joins_with(16);
}

#[test]
fn a_new_device_joins_with_17_vaults() {
    a_new_device_joins_with(17);
}

#[test]
fn a_new_device_joins_with_100_vaults() {
    a_new_device_joins_with(100);
}
