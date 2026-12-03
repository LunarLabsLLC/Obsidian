use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_security::{WEAK_BELOW_SCORE, Weak, audit, password};

fn login(title: &str, username: &str, secret: Option<&str>) -> Item {
    let mut item = Item::new(ItemKind::Login, title).unwrap();
    item.push(Field::text("username", FieldKind::Text, username).unwrap())
        .unwrap();
    if let Some(secret) = secret {
        item.push(Field::text("password", FieldKind::Hidden, secret).unwrap())
            .unwrap();
    }
    item
}

#[test]
fn weak_passwords_score_below_the_threshold() {
    let items = [
        login("Shop", "alice", Some("password1")),
        login("Bank", "alice", Some("vU7#qLz!9pX2rT$w")),
        login("Forum", "alice", Some("alice2024")),
    ];
    let report = audit(items.iter().enumerate()).unwrap();
    assert_eq!(report.checked, 3);
    let weak: Vec<usize> = report.weak.iter().map(|finding| finding.key).collect();
    assert_eq!(weak, [0, 2]);
    assert!(
        report
            .weak
            .iter()
            .all(|finding| finding.score < WEAK_BELOW_SCORE)
    );
}

#[test]
fn the_username_and_title_count_against_the_score() {
    let password = "correcthorsebattery";
    let alone = audit([(0, &login("Mail", "someone", Some(password)))]).unwrap();
    let named = audit([(0, &login("Mail", password, Some(password)))]).unwrap();
    assert!(alone.weak.is_empty());
    assert_eq!(named.weak, [Weak { key: 0, score: 0 }]);
}

#[test]
fn reused_passwords_are_grouped_in_vault_order() {
    let items = [
        login("A", "a", Some("vU7#qLz!9pX2rT$w")),
        login("B", "b", Some("Kp3$wQ8!zR6^mN2@")),
        login("C", "c", Some("vU7#qLz!9pX2rT$w")),
        login("D", "d", Some("Kp3$wQ8!zR6^mN2@")),
        login("E", "e", Some("vU7#qLz!9pX2rT$w")),
        login("F", "f", Some("Kp3$wQ8!zR6^mN2!")),
    ];
    let report = audit(items.iter().enumerate()).unwrap();
    assert_eq!(report.reused, [vec![0, 2, 4], vec![1, 3]]);
    assert!(report.weak.is_empty());
}

#[test]
fn items_without_a_password_are_skipped() {
    let note = Item::new(ItemKind::Note, "Note").unwrap();
    let items = [login("None", "a", None), note];
    assert!(items.iter().all(|item| password(item).is_none()));
    let report = audit(items.iter().enumerate()).unwrap();
    assert_eq!(report.checked, 0);
    assert!(report.weak.is_empty() && report.reused.is_empty());
}

#[test]
fn any_item_kind_with_a_password_field_is_checked() {
    let mut wifi = Item::new(ItemKind::Wifi, "Home").unwrap();
    wifi.push(Field::text("password", FieldKind::Hidden, "12345678").unwrap())
        .unwrap();
    let report = audit([(7, &wifi)]).unwrap();
    assert_eq!(report.checked, 1);
    assert_eq!(report.weak[0].key, 7);
}
