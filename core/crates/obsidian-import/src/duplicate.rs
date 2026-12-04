use obsidian_model::{Field, FieldKind, Item, ItemKind};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DuplicateKey {
    kind: String,
    place: String,
    username: String,
    content: [u8; 32],
}

pub fn duplicate_key(item: &Item) -> DuplicateKey {
    let username = ["username", "email"]
        .into_iter()
        .find_map(|name| visible_text(item, name))
        .map(|name| name.trim().to_lowercase())
        .unwrap_or_default();
    let host = (item.kind() == &ItemKind::Login)
        .then(|| {
            item.fields()
                .iter()
                .filter(|field| field.kind() == &FieldKind::Url)
                .filter_map(Field::as_text)
                .find_map(host)
        })
        .flatten();
    let place = host.unwrap_or_else(|| format!("title:{}", item.title().trim().to_lowercase()));
    DuplicateKey {
        kind: item.kind().name().to_owned(),
        place,
        username,
        content: content_digest(item),
    }
}

fn content_digest(item: &Item) -> [u8; 32] {
    let mut digest = Sha256::new();
    for field in item
        .fields()
        .iter()
        .filter(|field| field.kind().is_concealed() || field.kind() == &FieldKind::Multiline)
    {
        digest.update(field.name().as_bytes());
        digest.update([0]);
        digest.update(format!("{:?}", field.kind()).as_bytes());
        digest.update([0]);
        digest.update(field.as_text().unwrap_or_default().as_bytes());
        digest.update([1]);
    }
    digest.finalize().into()
}

fn visible_text<'a>(item: &'a Item, name: &str) -> Option<&'a str> {
    item.fields()
        .iter()
        .filter(|field| field.name() == name && !field.kind().is_concealed())
        .find_map(Field::as_text)
        .filter(|text| !text.trim().is_empty())
}

fn host(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.split_once(']')?.0,
        None => host.split_once(':').map_or(host, |(host, _)| host),
    };
    let host = host.trim_end_matches('.').to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    (!host.is_empty()).then(|| format!("host:{host}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(title: &str, url: Option<&str>, username: Option<&str>) -> Item {
        let mut item = Item::new(ItemKind::Login, title).unwrap();
        if let Some(url) = url {
            item.push(Field::text("url", FieldKind::Url, url).unwrap())
                .unwrap();
        }
        if let Some(username) = username {
            item.push(Field::text("username", FieldKind::Text, username).unwrap())
                .unwrap();
        }
        item
    }

    #[test]
    fn logins_match_on_normalized_host_and_username() {
        let first = login(
            "Example",
            Some("https://www.Example.com./login"),
            Some("Alice"),
        );
        let second = login(
            "Example account",
            Some("http://bob@example.com:8443?x=1"),
            Some(" alice "),
        );
        assert_eq!(duplicate_key(&first), duplicate_key(&second));
        let other_user = login("Example", Some("https://example.com"), Some("bob"));
        assert_ne!(duplicate_key(&first), duplicate_key(&other_user));
        let other_host = login("Example", Some("https://example.org"), Some("alice"));
        assert_ne!(duplicate_key(&first), duplicate_key(&other_host));
        assert_eq!(
            host("https://[2001:db8::1]:443/"),
            Some("host:2001:db8::1".to_owned())
        );
    }

    fn note(title: &str, text: &str) -> Item {
        let mut item = Item::new(ItemKind::Note, title).unwrap();
        item.push(Field::text("note", FieldKind::Multiline, text).unwrap())
            .unwrap();
        item
    }

    #[test]
    fn notes_with_one_title_and_different_text_get_different_keys() {
        assert_ne!(
            duplicate_key(&note("Untitled", "first secret text")),
            duplicate_key(&note("Untitled", "second different text"))
        );
        assert_eq!(
            duplicate_key(&note("Untitled", "same")),
            duplicate_key(&note("untitled", "same"))
        );
    }

    #[test]
    fn logins_on_one_host_with_different_passwords_get_different_keys() {
        let with_password = |password: &str| {
            let mut item = login("Shop", Some("https://example.com/shop"), Some("admin"));
            item.push(Field::text("password", FieldKind::Hidden, password).unwrap())
                .unwrap();
            item
        };
        assert_ne!(
            duplicate_key(&with_password("first-pw")),
            duplicate_key(&with_password("second-pw"))
        );
        assert_eq!(
            duplicate_key(&with_password("same-pw")),
            duplicate_key(&with_password("same-pw"))
        );
    }

    #[test]
    fn items_without_a_site_match_on_type_title_and_username() {
        let first = login("Router", None, Some("admin"));
        assert_eq!(
            duplicate_key(&first),
            duplicate_key(&login("ROUTER", None, Some("ADMIN")))
        );
        let note = Item::new(ItemKind::Note, "Router").unwrap();
        assert_ne!(duplicate_key(&first), duplicate_key(&note));
        assert_eq!(
            duplicate_key(&note),
            duplicate_key(&Item::new(ItemKind::Note, "router").unwrap())
        );
    }
}
