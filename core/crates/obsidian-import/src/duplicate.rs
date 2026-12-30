use std::collections::{HashMap, HashSet};

use obsidian_model::{Field, FieldKind, Item, ItemKind, WEBSITE_FIELD};
use obsidian_otp::{OtpKind, OtpUri};
use sha2::{Digest, Sha256};

pub(crate) const NEVER_OFFERED: &str = "url-never";

#[derive(Default)]
pub struct KnownItems(HashMap<DuplicateKey, Vec<(Sites, bool)>>);

impl KnownItems {
    pub fn insert(&mut self, item: &Item, stored: bool) {
        let known = self.0.entry(duplicate_key(item)).or_default();
        known.push((Sites::of(item), stored));
    }

    pub fn find_duplicate(&self, item: &Item) -> Option<bool> {
        let wanted = Sites::of(item);
        self.0
            .get(&duplicate_key(item))?
            .iter()
            .find(|(known, _)| wanted.are_covered_by(known))
            .map(|(_, stored)| *stored)
    }
}

fn address_fields(item: &Item) -> impl Iterator<Item = &Field> {
    let login = *item.kind() == ItemKind::Login;
    let fields = item.fields().iter();
    fields.filter(move |field| login && holds_address(field))
}

struct Sites {
    title: String,
    websites: HashSet<String>,
    offered: HashSet<String>,
    all: HashSet<String>,
}

impl Sites {
    fn of(item: &Item) -> Self {
        let is_url = |field: &&Field| *field.kind() == FieldKind::Url;
        let is_offered = |field: &&Field| is_url(field) || field.name() == WEBSITE_FIELD;
        Self {
            title: title(item),
            websites: address_fields(item)
                .filter(is_url)
                .filter_map(site)
                .collect(),
            offered: address_fields(item)
                .filter(is_offered)
                .filter_map(site)
                .collect(),
            all: address_fields(item).filter_map(site).collect(),
        }
    }

    fn are_covered_by(&self, known: &Self) -> bool {
        (!self.websites.is_empty() || self.title == known.title)
            && self.websites.is_subset(&known.websites)
            && self.offered.is_subset(&known.offered)
            && self.all.is_subset(&known.all)
    }
}

fn site(field: &Field) -> Option<String> {
    let url = field.as_text()?;
    Some(match address(url) {
        Some((host, "" | "80" | "443")) => host,
        Some((host, port)) => format!("{host}:{port}"),
        None => url.to_owned(),
    })
}

fn title(item: &Item) -> String {
    item.title().trim().to_lowercase()
}

fn holds_address(field: &Field) -> bool {
    let numbered = |base| match field.name().strip_prefix(base) {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('-')
            .is_some_and(|number| number.parse::<u32>().is_ok()),
        None => false,
    };
    *field.kind() == FieldKind::Url
        || (*field.kind() == FieldKind::Text
            && (numbered(WEBSITE_FIELD) || numbered(NEVER_OFFERED)))
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct DuplicateKey {
    kind: String,
    place: String,
    username: String,
    content: [u8; 32],
}

impl std::fmt::Debug for DuplicateKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DuplicateKey")
            .field("kind", &self.kind)
            .field("place", &self.place)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

fn duplicate_key(item: &Item) -> DuplicateKey {
    let username = ["username", "email"]
        .into_iter()
        .find_map(|name| visible_text(item, name))
        .map(|name| name.trim().to_lowercase())
        .unwrap_or_default();
    let host = address_fields(item)
        .filter_map(Field::as_text)
        .find_map(host);
    let place = host.unwrap_or_else(|| format!("title:{}", title(item)));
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
        update_with_value(&mut digest, field);
        digest.update([1]);
    }
    digest.finalize().into()
}

fn update_with_value(digest: &mut Sha256, field: &Field) {
    let text = field.as_text().unwrap_or_default();
    let parsed = (field.kind() == &FieldKind::Totp)
        .then(|| OtpUri::parse(text.trim()).ok())
        .flatten();
    match parsed {
        Some(otp) => {
            digest.update(b"otp");
            digest.update([0]);
            digest.update(otp.secret().expose());
            digest.update([0]);
            digest.update(format!("{:?}", otp.algorithm()).as_bytes());
            digest.update([0]);
            digest.update([otp.digits().get()]);
            digest.update([0]);
            match otp.kind() {
                OtpKind::Totp { period } => digest.update(period.seconds().to_be_bytes()),
                OtpKind::Hotp { counter } => digest.update(counter.to_be_bytes()),
            }
        }
        None => digest.update(text.as_bytes()),
    }
}

fn visible_text<'a>(item: &'a Item, name: &str) -> Option<&'a str> {
    item.fields()
        .iter()
        .filter(|field| field.name() == name && !field.kind().is_concealed())
        .find_map(Field::as_text)
        .filter(|text| !text.trim().is_empty())
}

fn host(url: &str) -> Option<String> {
    address(url).map(|(host, _)| format!("host:{host}"))
}

fn address(url: &str) -> Option<(String, &str)> {
    let url = url.trim();
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.split_once(']')?,
        None => host.split_at(host.find(':').unwrap_or(host.len())),
    };
    let host = host.trim_end_matches('.').to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    (!host.is_empty()).then(|| (host.to_owned(), port.trim_start_matches(':')))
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

    #[test]
    fn a_renamed_login_with_the_same_website_is_still_a_duplicate() {
        let site = Some("https://example.com");
        let mut known = KnownItems::default();
        known.insert(&login("Renamed here", site, Some("alice")), true);
        let again = login("Example", site, Some("alice"));
        assert_eq!(known.find_duplicate(&again), Some(true));
        assert_eq!(
            known.find_duplicate(&login("Example", None, Some("alice"))),
            None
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
    fn the_debug_form_leaves_out_the_content_digest() {
        let mut item = login("Shop", Some("https://example.com"), Some("admin"));
        item.push(Field::text("password", FieldKind::Hidden, "first-pw").unwrap())
            .unwrap();
        let shown = format!("{:?}", duplicate_key(&item));
        assert!(shown.contains("host:example.com"), "{shown}");
        assert!(!shown.contains("content"), "{shown}");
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

    fn login_with_totp(title: &str, totp: &str) -> Item {
        let mut item = login(title, Some("https://example.com"), Some("alice"));
        item.push(Field::text("totp", FieldKind::Totp, totp).unwrap())
            .unwrap();
        item
    }

    #[test]
    fn totp_digests_follow_the_secret_and_parameters_not_the_label() {
        let bare = login_with_totp("Example", "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP");
        let labelled = login_with_totp(
            "Example",
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        );
        assert_eq!(duplicate_key(&bare), duplicate_key(&labelled));
        let other_secret =
            login_with_totp("Example", "otpauth://totp/alice?secret=KRSXG5CTMVRXEZLU");
        assert_ne!(duplicate_key(&bare), duplicate_key(&other_secret));
        let other_digits = login_with_totp(
            "Example",
            "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=8",
        );
        assert_ne!(duplicate_key(&bare), duplicate_key(&other_digits));
    }

    fn on(sites: &[&str]) -> Item {
        let mut item = login("Shop", None, Some("alice"));
        for site in sites {
            item.push(Field::text("url", FieldKind::Url, site).unwrap())
                .unwrap();
        }
        item
    }

    #[test]
    fn a_login_is_known_only_when_one_login_has_all_its_websites() {
        const SHOP: &str = "https://shop.example/login";
        const PAY: &str = "https://pay.example";
        const HELP: &str = "https://help.example";
        let known_after = |known: &[&[&str]], sites: &[&str]| {
            let mut items = KnownItems::default();
            for (index, sites) in known.iter().enumerate() {
                items.insert(&on(sites), index == 0);
            }
            items.find_duplicate(&on(sites))
        };
        assert_eq!(known_after(&[&[SHOP]], &[SHOP]), Some(true));
        assert_eq!(known_after(&[&[SHOP]], &[SHOP, PAY]), None);
        assert_eq!(known_after(&[&[SHOP]], &[PAY, SHOP]), None);
        assert_eq!(known_after(&[&[SHOP, PAY]], &[SHOP]), Some(true));
        assert_eq!(
            known_after(&[&[SHOP, PAY, HELP]], &[SHOP, HELP, PAY]),
            Some(true)
        );
        assert_eq!(
            known_after(&[&[SHOP, PAY], &[SHOP, HELP]], &[SHOP, PAY, HELP]),
            None
        );
        assert_eq!(
            known_after(&[&[SHOP, PAY], &[SHOP, HELP]], &[SHOP, HELP]),
            Some(false)
        );
    }

    #[test]
    fn logins_without_a_website_are_never_merged_by_an_address_in_their_own_text() {
        let with = |title: &str, name: &str| {
            let mut item = login(title, None, Some("alice"));
            item.push(Field::text(name, FieldKind::Text, "https://one.example").unwrap())
                .unwrap();
            item
        };
        for name in [
            "url-never",
            "url-never-2",
            "url-neverland",
            "url-never-x",
            "url",
        ] {
            let mut known = KnownItems::default();
            known.insert(&with("Router", name), true);
            assert_eq!(known.find_duplicate(&with("Printer", name)), None, "{name}");
            assert_eq!(
                known.find_duplicate(&with("router", name)),
                Some(true),
                "{name}"
            );
        }
        let own = |name: &str, text: &str| {
            let mut item = login("Router", Some("https://shop.example"), Some("alice"));
            item.push(Field::text(name, FieldKind::Text, text).unwrap())
                .unwrap();
            Sites::of(&item).all.len()
        };
        assert_eq!(own("url-never-2", "https://one.example"), 2);
        assert_eq!(own("url-neverland", "https://one.example"), 1);
        assert_eq!(own("url-never-x", "https://one.example"), 1);
    }

    #[test]
    fn a_website_is_not_dropped_for_the_same_address_kept_as_text() {
        let mut known = KnownItems::default();
        let mut text = login("Shop", None, Some("alice"));
        text.push(Field::text("url", FieldKind::Text, "https://shop.example").unwrap())
            .unwrap();
        known.insert(&text, true);
        let website = on(&["https://shop.example"]);
        assert_eq!(known.find_duplicate(&website), None);
        known.insert(&website, false);
        assert_eq!(known.find_duplicate(&text), Some(true));
        assert_eq!(known.find_duplicate(&website), Some(false));
    }

    #[test]
    fn websites_are_compared_by_host_and_port() {
        let mut known = KnownItems::default();
        known.insert(&on(&["https://www.shop.example/login"]), true);
        assert_eq!(
            known.find_duplicate(&on(&["http://Shop.example:80/account"])),
            Some(true)
        );
        assert_eq!(
            known.find_duplicate(&on(&["https://shop.example:8443/login"])),
            None
        );
    }
}
