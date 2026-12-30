use obsidian_model::{Field, FieldKind, Item, ItemKind, MAX_FIELDS, WEBSITE_FIELD};
use obsidian_otp::OtpKind;

use crate::otp::{Names, OtpProblem, normalize};
use crate::text::{display, non_empty, printable};
use crate::{
    Format, Import, ImportError, ImportedItem, Lost, MAX_ITEMS, SkipReason, Skipped, Warning,
};

const UNTITLED: &str = "Untitled";

pub(crate) struct Builder {
    kind: ItemKind,
    title: Option<String>,
    fields: Vec<Field>,
    warnings: Vec<Warning>,
    vault: Option<String>,
    folder: Option<String>,
    section: Option<String>,
    tags: Vec<String>,
}

impl Builder {
    pub fn new(kind: ItemKind, title: Option<&str>) -> Self {
        Self {
            kind,
            title: title.and_then(display),
            fields: Vec::new(),
            warnings: Vec::new(),
            vault: None,
            folder: None,
            section: None,
            tags: Vec::new(),
        }
    }

    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    pub fn place(&mut self, vault: Option<&str>, folder: Option<&str>) {
        self.vault = vault.and_then(display);
        self.folder = folder.and_then(display);
    }

    pub fn tag(&mut self, tags: &[String]) {
        self.tags = tags.iter().filter_map(|tag| display(tag)).collect();
    }

    pub fn in_section(&mut self, section: Option<&str>) {
        self.section = section.and_then(display);
    }

    pub fn text(&mut self, name: &str, kind: FieldKind, value: Option<&str>) {
        let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
            return;
        };
        let value = match kind {
            FieldKind::Hidden | FieldKind::Multiline => value,
            _ => value.trim(),
        };
        let Some(name) = display(name) else {
            return self.warnings.push(Warning::FieldDropped(printable(name)));
        };
        let fallback = if kind.is_concealed() {
            FieldKind::Hidden
        } else {
            FieldKind::Multiline
        };
        let field = Field::text(&name, kind.clone(), value)
            .or_else(|_| match kind {
                FieldKind::Hidden | FieldKind::Multiline | FieldKind::Text => {
                    Field::text(&name, fallback.clone(), value)
                }
                _ => Field::text(&name, FieldKind::Text, value),
            })
            .or_else(|_| Field::text(&name, fallback, value))
            .and_then(|field| match &self.section {
                Some(section) => field.with_section(section),
                None => Ok(field),
            });
        match field {
            Ok(field) => self.fields.push(field),
            Err(_) => self.warnings.push(Warning::FieldDropped(name)),
        }
    }

    pub fn flag(&mut self, name: &str, value: bool) {
        if let Some(field) = display(name).and_then(|name| Field::boolean(&name, value).ok()) {
            self.fields.push(field);
        }
    }

    pub fn otp(&mut self, name: &str, value: Option<&str>, names: Names<'_>) {
        let Some(value) = non_empty(value) else {
            return;
        };
        let names = Names {
            issuer: names.issuer.or(self.title.as_deref()),
            ..names
        };
        match normalize(value, names) {
            Ok(otp) => {
                if matches!(otp.kind(), OtpKind::Hotp { .. }) {
                    self.warn(Warning::HotpCounterMayBeBehind);
                }
                self.text(name, FieldKind::Totp, Some(&otp.to_uri()));
            }
            Err(problem) => {
                self.warn(match problem {
                    OtpProblem::Steam => Warning::SteamOtpKeptHidden,
                    OtpProblem::Invalid(error) => Warning::InvalidOtpKeptHidden(error),
                });
                self.text(name, FieldKind::Hidden, Some(value));
            }
        }
    }

    pub fn lost(&mut self, lost: Lost) {
        self.warn(Warning::NotCarried(lost));
    }

    fn warn(&mut self, warning: Warning) {
        if !self.warnings.contains(&warning) {
            self.warnings.push(warning);
        }
    }

    pub fn finish(mut self) -> Result<ImportedItem, SkipReason> {
        let title = self.title.clone().unwrap_or_else(|| self.fallback_title());
        let mut item = Item::new(self.kind, &title).map_err(|_| SkipReason::TooLarge)?;
        if self.fields.len() > MAX_FIELDS {
            self.fields.truncate(MAX_FIELDS);
            self.warnings.push(Warning::NotCarried(Lost::ExtraFields));
        }
        let url = |field: &Field| field.name() == WEBSITE_FIELD;
        let text = |field: &Field| url(field) && *field.kind() == FieldKind::Text;
        let mut fields = self.fields.iter();
        let website = fields.any(|field| url(field) && item.is_website(field));
        while website && let Some(index) = self.fields.iter().position(text) {
            let mut names = (2..).map(|number| format!("{WEBSITE_FIELD}-{number}"));
            let free = |name: &String| self.fields.iter().all(|field| field.name() != name);
            let name = names.find(free).unwrap_or_default();
            let field = self.fields.remove(index).renamed(&name);
            let field = field.map_err(|_| SkipReason::TooLarge)?;
            self.fields.insert(index, field);
        }
        item.set_fields(self.fields)
            .map_err(|_| SkipReason::TooLarge)?;
        let named = item.fields().iter().enumerate();
        let (websites, others): (Vec<_>, Vec<_>) = named
            .filter(|(_, field)| url(field))
            .map(|(index, field)| (index, item.is_website(field)))
            .partition(|(_, website)| *website);
        for (index, _) in websites.into_iter().skip(usize::from(others.is_empty())) {
            item.number_website(index)
                .map_err(|_| SkipReason::TooLarge)?;
        }
        item.to_cbor().map_err(|_| SkipReason::TooLarge)?;
        Ok(ImportedItem {
            item,
            vault: self.vault,
            folder: self.folder,
            tags: self.tags,
            warnings: self.warnings,
        })
    }

    fn fallback_title(&self) -> String {
        ["username", "email", "url", "ssid", "alias"]
            .into_iter()
            .find_map(|name| {
                self.fields
                    .iter()
                    .find(|field| field.name() == name && !field.kind().is_concealed())
                    .and_then(Field::as_text)
                    .and_then(display)
            })
            .unwrap_or_else(|| UNTITLED.to_owned())
    }
}

pub(crate) struct Collector {
    limit: usize,
    items: Vec<ImportedItem>,
    skipped: Vec<Skipped>,
    ignored_columns: Vec<String>,
}

impl Default for Collector {
    fn default() -> Self {
        Self::with_limit(MAX_ITEMS)
    }
}

impl Collector {
    pub fn with_limit(limit: usize) -> Self {
        Self {
            limit,
            items: Vec::new(),
            skipped: Vec::new(),
            ignored_columns: Vec::new(),
        }
    }

    pub fn add(&mut self, builder: Builder) -> Result<(), ImportError> {
        self.ensure_room()?;
        let source_name = builder.title().map(str::to_owned);
        match builder.finish() {
            Ok(item) => self.items.push(item),
            Err(reason) => self.skipped.push(Skipped {
                source_name,
                reason,
            }),
        }
        Ok(())
    }

    pub fn push(&mut self, item: ImportedItem) -> Result<(), ImportError> {
        self.ensure_room()?;
        self.items.push(item);
        Ok(())
    }

    pub fn skip(
        &mut self,
        source_name: Option<&str>,
        reason: SkipReason,
    ) -> Result<(), ImportError> {
        self.ensure_room()?;
        self.skipped.push(Skipped {
            source_name: source_name.and_then(display),
            reason,
        });
        Ok(())
    }

    pub fn ignore_columns(&mut self, columns: Vec<String>) {
        self.ignored_columns = columns;
    }

    pub fn finish(self, format: Format) -> Import {
        Import {
            format,
            items: self.items,
            skipped: self.skipped,
            ignored_columns: self.ignored_columns,
        }
    }

    fn ensure_room(&self) -> Result<(), ImportError> {
        if self.items.len() + self.skipped.len() >= self.limit {
            return Err(ImportError::TooManyItems);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn further_websites_of_a_login_get_names_of_their_own() {
        let built = |kind, urls: &[(&str, &str)]| -> Vec<String> {
            let mut builder = Builder::new(kind, Some("Site"));
            for (name, value) in urls {
                builder.text(name, FieldKind::Url, Some(value));
            }
            let item = builder.finish().unwrap().item;
            let line = |field: &Field| format!("{}={}", field.name(), field.as_text().unwrap());
            item.fields().iter().map(line).collect()
        };
        assert_eq!(
            built(
                ItemKind::Login,
                &[("url", "one"), ("url", "two"), ("url", "three")]
            ),
            ["url=one", "website-2=two", "website-3=three"]
        );
        assert_eq!(
            built(
                ItemKind::Login,
                &[("url", "one"), ("url", "two"), ("website-2", "own")]
            ),
            ["url=one", "website-3=two", "website-2=own"]
        );
        assert_eq!(
            built(
                ItemKind::Login,
                &[("url", "not a url"), ("url", "one"), ("url", "two")]
            ),
            ["url-2=not a url", "url=one", "website-2=two"]
        );
        assert_eq!(
            built(
                ItemKind::Login,
                &[
                    ("url", "own words"),
                    ("url-2", "taken"),
                    ("url", "one"),
                    ("url", "more words")
                ]
            ),
            [
                "url-3=own words",
                "url-2=taken",
                "url=one",
                "url-4=more words"
            ]
        );
        assert_eq!(
            built(ItemKind::Login, &[("url", "own words")]),
            ["url=own words"]
        );
        let mut builder = Builder::new(ItemKind::Login, Some("Site"));
        builder.text("url", FieldKind::Url, Some("one"));
        builder.text("url", FieldKind::Hidden, Some("secret"));
        builder.text("url", FieldKind::Text, Some("own words"));
        let item = builder.finish().unwrap().item;
        let names = item.fields().iter().map(Field::name);
        assert_eq!(names.collect::<Vec<_>>(), ["website-2", "url", "url-2"]);
        assert_eq!(
            built(ItemKind::Server, &[("url", "not a url"), ("url", "one")]),
            ["url=not a url", "url=one"]
        );
        assert_eq!(
            built(ItemKind::Server, &[("url", "one"), ("url", "two")]),
            ["url=one", "url=two"]
        );
    }

    #[test]
    fn values_that_do_not_fit_their_kind_fall_back_to_text() {
        let mut builder = Builder::new(ItemKind::Login, Some("Site"));
        builder.text("email", FieldKind::Email, Some("not an email"));
        builder.text("url", FieldKind::Url, Some("  https://example.com/a b  "));
        builder.text("password", FieldKind::Hidden, Some("  spaced  "));
        builder.text("username", FieldKind::Text, Some("   "));
        builder.text("note", FieldKind::Multiline, Some(&"x".repeat(40 * 1024)));
        let imported = builder.finish().unwrap();
        let fields = imported.item.fields();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0].kind(), &FieldKind::Text);
        assert_eq!(fields[1].kind(), &FieldKind::Text);
        assert_eq!(fields[1].as_text(), Some("https://example.com/a b"));
        assert_eq!(fields[2].as_text(), Some("  spaced  "));
        assert_eq!(
            imported.warnings,
            [Warning::FieldDropped("note".to_owned())]
        );
    }

    #[test]
    fn an_untitled_item_is_named_after_its_username_or_left_untitled() {
        let mut builder = Builder::new(ItemKind::Login, Some(" \u{200B} "));
        builder.text("username", FieldKind::Text, Some("pat"));
        assert_eq!(builder.finish().unwrap().item.title(), "pat");
        let bare = Builder::new(ItemKind::Note, None).finish().unwrap();
        assert_eq!(bare.item.title(), UNTITLED);
    }

    #[test]
    fn unusable_one_time_passwords_are_kept_hidden_with_a_warning() {
        let mut builder = Builder::new(ItemKind::Login, Some("Game"));
        builder.otp("totp", Some("steam://GEZDGNBVGY3TQOJQ"), Names::default());
        builder.otp("backup", Some("not a secret!"), Names::default());
        let imported = builder.finish().unwrap();
        assert!(
            imported
                .item
                .fields()
                .iter()
                .all(|field| field.kind() == &FieldKind::Hidden)
        );
        assert_eq!(imported.warnings.len(), 2);
    }

    #[test]
    fn the_item_cap_holds() {
        let mut collector = Collector::default();
        for _ in 0..MAX_ITEMS {
            collector.skip(None, SkipReason::InTrash).unwrap();
        }
        assert_eq!(
            collector.add(Builder::new(ItemKind::Note, None)),
            Err(ImportError::TooManyItems)
        );
    }
}
