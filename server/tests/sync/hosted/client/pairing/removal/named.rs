use obsidian_model::date_of;

use super::listed::{entry, this};
use super::*;

type Label = (Option<String>, Option<String>);

fn label(phone: &Phone) -> Label {
    let device = this(phone);
    (device.name, device.added_on)
}

fn named(name: &str) -> Phone {
    let phone = Phone::new();
    phone.store.use_device_name(name.to_owned(), 0).unwrap();
    phone
}

#[test]
fn a_new_phone_is_named_with_its_date_and_one_on_an_older_account_waits() {
    everywhere(|place| {
        let sync = |phone: &Phone| phone.store.sync_now(place.wire.clone()).unwrap();
        let today = date_of(crate::common::now_secs().cast_signed());
        let dated = |name: &str| (Some(name.to_owned()), Some(today.clone()));
        let older = &place.phone;
        older
            .store
            .use_device_name("Kestrel one".to_owned(), 0)
            .unwrap();
        sync(older);
        assert_eq!(label(older), (None, None));

        place.rest();
        let sub = person();
        let (first, created) = Phone::with_vault();
        first
            .store
            .use_device_name("Kestrel two".to_owned(), 0)
            .unwrap();
        place.wire.lose_reply_once(ACCOUNTS);
        place.try_sign_up(&first, &created, sub).unwrap_err();
        assert_eq!(label(&first), dated("Kestrel two"));
        place.sign_up(&first, &created, sub);
        assert_eq!(label(&first), dated("Kestrel two"));
        place.rest();
        let second = named("Kestrel three");
        let key = &created.secret_key;
        if place.hosted {
            let (sign_in, _) = entered(&place.wire, sub);
            second.sign_in(&sign_in, key, password(), &place.wire)
        } else {
            second.sign_in_local(&created, key, password(), &place.wire)
        }
        .unwrap();
        assert_eq!(label(&second), dated("Kestrel three"));

        older
            .store
            .set_account_name(Some("Mara Demo".to_owned()))
            .unwrap();
        sync(older);
        assert_eq!(label(older), (Some("Kestrel one".to_owned()), None));
        place.rest();
        let paired = named("Kestrel four");
        pairing_accept(place.checked(), place.wire.clone(), paired.store.clone()).unwrap();
        assert_eq!(label(&paired), dated("Kestrel four"));

        let mut keys = Vec::new();
        for (new, known) in [(&second, &first), (&paired, older)] {
            for phone in [new, known, new] {
                sync(phone);
            }
            for (phone, other) in [(new, known), (known, new)] {
                let id = this(other).device_id;
                let listed = entry(phone, &id).unwrap();
                assert_eq!((listed.name, listed.added_on), label(other));
                keys.push(format!("device.{id}"));
            }
        }
        let mut private: Vec<_> = keys.iter().map(String::as_str).collect();
        private.push("Kestrel");
        assert_no_plaintext(&place.h, &private);
        private.push(&today);
        let sent = place.wire.sent.lock().unwrap();
        for text in private {
            assert!(!sent.windows(text.len()).any(|part| part == text.as_bytes()));
        }
    });
}
