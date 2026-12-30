mod field;
mod kind;
mod template;

use zeroize::Zeroizing;

use crate::codec::{self, MapWriter, Reader, Unknown};
use crate::{ID_LEN, ModelError, is_valid_display_text};

pub use field::{Field, MAX_LINE_LEN, MAX_MULTILINE_LEN, WEBSITE_FIELD, date_of, is_date};
pub use kind::{FieldKind, ItemKind};
pub use template::{MAX_TEMPLATE_FIELDS, TEMPLATE_VERSION, Template, TemplateField};

pub const ITEM_VERSION: u64 = 1;
pub const MAX_ITEM_LEN: usize = 64 * 1024;
pub const MAX_FIELDS: usize = 128;

const SERVICE_WRITE_KEY: &str = "service_write";

pub struct Item {
    kind: ItemKind,
    title: String,
    fields: Vec<Field>,
    service_write: Option<[u8; ID_LEN]>,
    unknown: Unknown,
}

impl Item {
    pub fn new(kind: ItemKind, title: &str) -> Result<Self, ModelError> {
        if !kind.is_known() || !is_valid_display_text(title) {
            return Err(ModelError::InvalidField);
        }
        Ok(Self {
            kind,
            title: title.to_owned(),
            fields: Vec::new(),
            service_write: None,
            unknown: Unknown::new(),
        })
    }

    pub fn service_write(&self) -> Option<[u8; ID_LEN]> {
        self.service_write
    }

    pub fn mark_service_write(&mut self, id: [u8; ID_LEN]) {
        self.service_write = Some(id);
    }

    pub fn kind(&self) -> &ItemKind {
        &self.kind
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|field| field.name() == name)
    }

    pub fn field_mut(&mut self, name: &str) -> Option<&mut Field> {
        self.fields.iter_mut().find(|field| field.name() == name)
    }

    pub fn urls(&self) -> Vec<&Field> {
        let mut urls: Vec<&Field> = self
            .fields
            .iter()
            .filter(|field| field.kind() == &FieldKind::Url)
            .collect();
        urls.sort_by_key(|field| field.website_number().unwrap_or(u32::MAX));
        urls
    }

    pub fn websites(&self) -> impl Iterator<Item = &Field> {
        self.urls()
            .into_iter()
            .filter(|field| field.website_number().is_some())
    }

    pub fn website_mut(&mut self, index: usize) -> Option<&mut Field> {
        let wanted: *const Field = self.websites().nth(index)?;
        self.fields
            .iter_mut()
            .find(|field| std::ptr::eq(&**field, wanted))
    }

    pub fn new_website_name(&self) -> String {
        let last = self.websites().last().and_then(Field::website_number);
        last.map_or_else(
            || WEBSITE_FIELD.to_owned(),
            |last| {
                (u64::from(last.max(1)) + 1..)
                    .map(|number| format!("website-{number}"))
                    .find(|name| self.field(name).is_none())
                    .unwrap_or_default()
            },
        )
    }

    pub fn number_website(&mut self, index: usize) -> Result<(), ModelError> {
        let name = self.new_website_name();
        let field = self.fields.remove(index).renamed(&name)?;
        self.fields.insert(index, field);
        Ok(())
    }

    pub fn field_or_website(&self, name: &str) -> Option<&Field> {
        self.field(name).or_else(|| {
            let index = field::website_number(name)?.saturating_sub(1);
            self.websites().nth(usize::try_from(index).ok()?)
        })
    }

    pub fn is_website(&self, field: &Field) -> bool {
        matches!(self.kind, ItemKind::Login | ItemKind::ApiCredential)
            && field.website_number().is_some()
    }

    pub fn shown_name<'a>(&self, field: &'a Field) -> &'a str {
        let first = || self.websites().next();
        if self.is_website(field) && first().is_some_and(|first| std::ptr::eq(first, field)) {
            WEBSITE_FIELD
        } else {
            field.name()
        }
    }

    pub fn settle_websites(&mut self, typed: &[(usize, bool)]) -> Result<(), ModelError> {
        let mut texts = Vec::new();
        for &(index, added) in typed {
            let field = &self.fields[index];
            if !self.is_website(field) {
                continue;
            }
            texts.extend(field.as_text().map(|text| Zeroizing::new(text.to_owned())));
            let named = self
                .fields
                .iter()
                .filter(|other| other.name() == field.name());
            if added && named.count() > 1 {
                self.number_website(index)?;
            }
        }
        for text in &texts {
            let same = |field: &&Field| field.as_text() == Some(text.as_str());
            let at = |copy: &Field| {
                self.fields
                    .iter()
                    .position(|field| std::ptr::eq(field, copy))
            };
            let copies = self.websites().filter(same).skip(1).filter_map(at);
            let mut copies: Vec<usize> = copies.collect();
            copies.sort_unstable();
            for index in copies.into_iter().rev() {
                self.fields.remove(index);
            }
        }
        Ok(())
    }

    pub fn set_title(&mut self, title: &str) -> Result<(), ModelError> {
        if !is_valid_display_text(title) {
            return Err(ModelError::InvalidField);
        }
        self.title = title.to_owned();
        Ok(())
    }

    pub fn push(&mut self, field: Field) -> Result<(), ModelError> {
        if self.fields.len() >= MAX_FIELDS {
            return Err(ModelError::TooLarge);
        }
        self.fields.push(field);
        Ok(())
    }

    pub fn take_fields(&mut self) -> Vec<Field> {
        std::mem::take(&mut self.fields)
    }

    pub fn set_fields(&mut self, fields: Vec<Field>) -> Result<(), ModelError> {
        if fields.len() > MAX_FIELDS {
            return Err(ModelError::TooLarge);
        }
        self.fields = fields;
        Ok(())
    }

    pub fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>, ModelError> {
        let mut map = MapWriter::default();
        map.entry("v", codec::uint(ITEM_VERSION));
        map.entry("type", codec::text(self.kind.name()));
        map.entry("title", codec::text(&self.title));
        let fields: Vec<_> = self.fields.iter().map(Field::encode).collect();
        map.entry("fields", codec::array(&fields));
        if let Some(id) = &self.service_write {
            map.entry(SERVICE_WRITE_KEY, codec::bytes(id));
        }
        map.unknown(&self.unknown);
        let encoded = map.finish();
        if encoded.len() > MAX_ITEM_LEN {
            return Err(ModelError::TooLarge);
        }
        Ok(encoded)
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ModelError> {
        if bytes.len() > MAX_ITEM_LEN {
            return Err(ModelError::TooLarge);
        }
        let item = codec::whole(bytes, |reader| {
            let (mut version, mut kind, mut title, mut fields) = (None, None, None, None);
            let mut service_write = None;
            let mut unknown = Unknown::new();
            for (key, span) in reader.map()? {
                match key {
                    "v" => version = Some(codec::whole(span, Reader::uint)?),
                    "type" => kind = Some(ItemKind::from_name(codec::whole(span, Reader::text)?)),
                    "title" => title = Some(codec::whole(span, Reader::text)?.to_owned()),
                    "fields" => fields = Some(span),
                    SERVICE_WRITE_KEY => {
                        service_write = Some(
                            codec::whole(span, Reader::bytes)?
                                .try_into()
                                .map_err(|_| ModelError::Malformed)?,
                        );
                    }
                    _ => codec::keep_unknown(&mut unknown, key, span)?,
                }
            }
            if version.ok_or(ModelError::Malformed)? != ITEM_VERSION {
                return Err(ModelError::UnsupportedVersion);
            }
            let fields = codec::whole(fields.ok_or(ModelError::Malformed)?, |reader| {
                let count = reader.array()?;
                if count > MAX_FIELDS as u64 {
                    return Err(ModelError::TooLarge);
                }
                (0..count).map(|_| Field::decode(reader)).collect()
            })?;
            Ok(Self {
                kind: kind.ok_or(ModelError::Malformed)?,
                title: title.ok_or(ModelError::Malformed)?,
                fields,
                service_write,
                unknown,
            })
        })?;
        if !is_valid_display_text(&item.title) {
            return Err(ModelError::InvalidField);
        }
        if item.to_cbor()?.as_slice() != bytes {
            return Err(ModelError::NonCanonical);
        }
        Ok(item)
    }
}
