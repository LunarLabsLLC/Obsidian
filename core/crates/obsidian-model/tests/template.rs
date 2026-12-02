use obsidian_model::{
    AttachmentId, Field, FieldKind, Item, ItemKind, ModelError, Template, TemplateField,
};

fn sample(kind: &FieldKind) -> Field {
    match kind {
        FieldKind::Boolean => Field::boolean("x", true),
        FieldKind::Attachment => Field::attachment("x", AttachmentId([7; 16])),
        FieldKind::Url => Field::text("x", kind.clone(), "https://example.com"),
        FieldKind::Email => Field::text("x", kind.clone(), "a@example.com"),
        FieldKind::Phone => Field::text("x", kind.clone(), "+1 555 0100"),
        FieldKind::Date => Field::text("x", kind.clone(), "2030-01-31"),
        FieldKind::Number => Field::text("x", kind.clone(), "22"),
        FieldKind::Totp => Field::text(
            "x",
            kind.clone(),
            "otpauth://totp/A:b?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=A",
        ),
        _ => Field::text("x", kind.clone(), "value"),
    }
    .unwrap()
}

fn named(template_field: &TemplateField) -> Field {
    match template_field.kind() {
        FieldKind::Boolean => Field::boolean(template_field.name(), true),
        FieldKind::Attachment => Field::attachment(template_field.name(), AttachmentId([7; 16])),
        kind => Field::text(
            template_field.name(),
            kind.clone(),
            sample(kind).as_text().unwrap(),
        ),
    }
    .unwrap()
}

#[test]
fn every_known_item_type_has_a_template_that_its_full_item_satisfies() {
    for kind in ItemKind::KNOWN {
        let template = Template::builtin(&kind).unwrap();
        let mut item = Item::new(kind.clone(), "Example").unwrap();
        for field in template.fields() {
            item.push(named(field)).unwrap();
        }
        item.push(Field::text("Custom label", FieldKind::Text, "extra").unwrap())
            .unwrap();
        template.check(&item).unwrap();
        let decoded = Item::from_cbor(&item.to_cbor().unwrap()).unwrap();
        template.check(&decoded).unwrap();
        assert_eq!(decoded.fields().len(), template.fields().len() + 1);
    }
    assert!(Template::builtin(&ItemKind::Unknown("vehicle".to_owned())).is_none());
}

#[test]
fn a_template_refuses_missing_required_fields_wrong_types_and_other_item_types() {
    let template = Template::builtin(&ItemKind::Wifi).unwrap();
    let mut item = Item::new(ItemKind::Wifi, "Home").unwrap();
    assert_eq!(template.check(&item), Err(ModelError::TemplateMismatch));
    item.push(Field::text("ssid", FieldKind::Text, "home").unwrap())
        .unwrap();
    template.check(&item).unwrap();
    item.push(Field::text("password", FieldKind::Text, "visible").unwrap())
        .unwrap();
    assert_eq!(template.check(&item), Err(ModelError::TemplateMismatch));
    let other = Item::new(ItemKind::Login, "Home").unwrap();
    assert_eq!(template.check(&other), Err(ModelError::TemplateMismatch));
}

#[test]
fn custom_templates_round_trip_and_refuse_duplicate_names() {
    let template = Template::custom(
        "Bike lock",
        vec![
            TemplateField::new("combination", FieldKind::Hidden, true).unwrap(),
            TemplateField::new("serial", FieldKind::Text, false).unwrap(),
        ],
    )
    .unwrap();
    let encoded = template.to_cbor();
    let decoded = Template::from_cbor(&encoded).unwrap();
    assert_eq!(decoded.title(), Some("Bike lock"));
    assert_eq!(decoded.fields()[0].name(), "combination");
    assert!(decoded.fields()[0].required());
    assert_eq!(decoded.to_cbor().as_slice(), encoded.as_slice());
    let mut item = Item::new(ItemKind::Custom, "Garage").unwrap();
    assert_eq!(decoded.check(&item), Err(ModelError::TemplateMismatch));
    item.push(Field::text("combination", FieldKind::Hidden, "4711").unwrap())
        .unwrap();
    decoded.check(&item).unwrap();
    assert!(
        Template::custom(
            "Twice",
            vec![
                TemplateField::new("a", FieldKind::Text, false).unwrap(),
                TemplateField::new("a", FieldKind::Hidden, false).unwrap(),
            ],
        )
        .is_err()
    );
    assert!(TemplateField::new("geo", FieldKind::Unknown("geo".to_owned()), false).is_err());
}
