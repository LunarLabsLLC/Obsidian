use zeroize::Zeroizing;

use crate::codec::{self, MapWriter, Reader, Unknown};
use crate::{FieldKind, Item, ItemKind, ModelError, is_valid_display_text};

pub const TEMPLATE_VERSION: u64 = 1;
pub const MAX_TEMPLATE_FIELDS: usize = 64;
const MAX_TEMPLATE_LEN: usize = 16 * 1024;

pub struct TemplateField {
    name: String,
    kind: FieldKind,
    required: bool,
    unknown: Unknown,
}

impl TemplateField {
    pub fn new(name: &str, kind: FieldKind, required: bool) -> Result<Self, ModelError> {
        if !is_valid_display_text(name) || matches!(kind, FieldKind::Unknown(_)) {
            return Err(ModelError::InvalidField);
        }
        Ok(Self {
            name: name.to_owned(),
            kind,
            required,
            unknown: Unknown::new(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn kind(&self) -> &FieldKind {
        &self.kind
    }

    pub fn required(&self) -> bool {
        self.required
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut map = MapWriter::default();
        map.entry("name", codec::text(&self.name));
        map.entry("type", codec::text(self.kind.name()));
        map.entry("required", codec::boolean(self.required));
        map.unknown(&self.unknown);
        map.finish()
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, ModelError> {
        let (mut name, mut kind, mut required) = (None, None, None);
        let mut unknown = Unknown::new();
        for (key, span) in reader.map()? {
            match key {
                "name" => name = Some(codec::whole(span, Reader::text)?),
                "type" => kind = Some(FieldKind::from_name(codec::whole(span, Reader::text)?)),
                "required" => required = Some(codec::whole(span, Reader::boolean)?),
                _ => codec::keep_unknown(&mut unknown, key, span)?,
            }
        }
        let mut field = Self::new(
            name.ok_or(ModelError::Malformed)?,
            kind.ok_or(ModelError::Malformed)?,
            required.ok_or(ModelError::Malformed)?,
        )?;
        field.unknown = unknown;
        Ok(field)
    }
}

pub struct Template {
    kind: ItemKind,
    title: Option<String>,
    fields: Vec<TemplateField>,
    unknown: Unknown,
}

impl Template {
    pub fn builtin(kind: &ItemKind) -> Option<Self> {
        let fields = builtin_fields(kind)?
            .iter()
            .map(|(name, kind, required)| TemplateField::new(name, kind.clone(), *required))
            .collect::<Result<_, _>>()
            .expect("built-in template fields are valid");
        Some(Self {
            kind: kind.clone(),
            title: None,
            fields,
            unknown: Unknown::new(),
        })
    }

    pub fn custom(title: &str, fields: Vec<TemplateField>) -> Result<Self, ModelError> {
        let template = Self {
            kind: ItemKind::Custom,
            title: Some(title.to_owned()),
            fields,
            unknown: Unknown::new(),
        };
        template.validate()?;
        Ok(template)
    }

    pub fn kind(&self) -> &ItemKind {
        &self.kind
    }

    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    pub fn fields(&self) -> &[TemplateField] {
        &self.fields
    }

    pub fn check(&self, item: &Item) -> Result<(), ModelError> {
        if item.kind() != &self.kind {
            return Err(ModelError::TemplateMismatch);
        }
        for expected in &self.fields {
            let mut named = item
                .fields()
                .iter()
                .filter(|field| field.name() == expected.name)
                .peekable();
            if expected.required && named.peek().is_none() {
                return Err(ModelError::TemplateMismatch);
            }
            if named.any(|field| field.kind() != &expected.kind) {
                return Err(ModelError::TemplateMismatch);
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), ModelError> {
        let titled = self.title.as_deref().is_none_or(is_valid_display_text);
        let unique = self.fields.iter().enumerate().all(|(index, field)| {
            self.fields[..index]
                .iter()
                .all(|earlier| earlier.name != field.name)
        });
        if titled && unique && self.fields.len() <= MAX_TEMPLATE_FIELDS && self.kind.is_known() {
            Ok(())
        } else {
            Err(ModelError::InvalidField)
        }
    }

    pub fn to_cbor(&self) -> Zeroizing<Vec<u8>> {
        let mut map = MapWriter::default();
        map.entry("v", codec::uint(TEMPLATE_VERSION));
        map.entry("type", codec::text(self.kind.name()));
        if let Some(title) = &self.title {
            map.entry("title", codec::text(title));
        }
        let fields: Vec<_> = self.fields.iter().map(TemplateField::encode).collect();
        map.entry("fields", codec::array(&fields));
        map.unknown(&self.unknown);
        map.finish()
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ModelError> {
        if bytes.len() > MAX_TEMPLATE_LEN {
            return Err(ModelError::TooLarge);
        }
        let template = codec::whole(bytes, |reader| {
            let (mut version, mut kind, mut title, mut fields) = (None, None, None, None);
            let mut unknown = Unknown::new();
            for (key, span) in reader.map()? {
                match key {
                    "v" => version = Some(codec::whole(span, Reader::uint)?),
                    "type" => kind = Some(ItemKind::from_name(codec::whole(span, Reader::text)?)),
                    "title" => title = Some(codec::whole(span, Reader::text)?.to_owned()),
                    "fields" => {
                        fields = Some(codec::whole(span, |reader| {
                            let count = reader.array()?;
                            if count > MAX_TEMPLATE_FIELDS as u64 {
                                return Err(ModelError::TooLarge);
                            }
                            (0..count).map(|_| TemplateField::decode(reader)).collect()
                        })?)
                    }
                    _ => codec::keep_unknown(&mut unknown, key, span)?,
                }
            }
            if version.ok_or(ModelError::Malformed)? != TEMPLATE_VERSION {
                return Err(ModelError::UnsupportedVersion);
            }
            Ok(Self {
                kind: kind.ok_or(ModelError::Malformed)?,
                title,
                fields: fields.ok_or(ModelError::Malformed)?,
                unknown,
            })
        })?;
        template.validate()?;
        if template.to_cbor().as_slice() != bytes {
            return Err(ModelError::NonCanonical);
        }
        Ok(template)
    }
}

type Builtin = &'static [(&'static str, FieldKind, bool)];

const NOTE: (&str, FieldKind, bool) = ("note", FieldKind::Multiline, false);

fn builtin_fields(kind: &ItemKind) -> Option<Builtin> {
    use FieldKind::{
        Attachment, Boolean, Date, Email, Hidden, Multiline, Number, Phone, Text, Totp, Url,
    };
    Some(match kind {
        ItemKind::Login => &[
            ("email", Email, false),
            ("username", Text, false),
            ("password", Hidden, false),
            ("url", Url, false),
            ("totp", Totp, false),
            NOTE,
        ],
        ItemKind::Password => &[("password", Hidden, true), NOTE],
        ItemKind::Note => &[("note", Multiline, true)],
        ItemKind::Card => &[
            ("cardholder", Text, false),
            ("number", Hidden, true),
            ("expiry", Text, false),
            ("security-code", Hidden, false),
            ("pin", Hidden, false),
            NOTE,
        ],
        ItemKind::Identity => &[
            ("full-name", Text, false),
            ("email", Email, false),
            ("phone", Phone, false),
            ("address", Multiline, false),
            ("birth-date", Date, false),
            NOTE,
        ],
        ItemKind::Alias => &[("alias", Email, true), ("forwards-to", Email, false), NOTE],
        ItemKind::Passkey => &[
            ("relying-party", Text, true),
            ("username", Text, false),
            ("user-handle", Hidden, false),
            ("credential-id", Text, true),
            ("private-key", Hidden, true),
            NOTE,
        ],
        ItemKind::SshKey => &[
            ("private-key", Hidden, true),
            ("public-key", Multiline, false),
            ("passphrase", Hidden, false),
            ("fingerprint", Text, false),
            NOTE,
        ],
        ItemKind::ApiCredential => &[
            ("key-id", Text, false),
            ("secret", Hidden, true),
            ("url", Url, false),
            ("expires", Date, false),
            NOTE,
        ],
        ItemKind::Database => &[
            ("type", Text, false),
            ("host", Text, false),
            ("port", Number, false),
            ("database", Text, false),
            ("username", Text, false),
            ("password", Hidden, false),
            NOTE,
        ],
        ItemKind::Server => &[
            ("host", Text, true),
            ("port", Number, false),
            ("username", Text, false),
            ("password", Hidden, false),
            ("private-key", Hidden, false),
            NOTE,
        ],
        ItemKind::License => &[
            ("product", Text, false),
            ("license-key", Hidden, true),
            ("licensee", Text, false),
            ("email", Email, false),
            ("expires", Date, false),
            NOTE,
        ],
        ItemKind::Wifi => &[
            ("ssid", Text, true),
            ("password", Hidden, false),
            ("security", Text, false),
            ("hidden-network", Boolean, false),
            NOTE,
        ],
        ItemKind::RecoveryCodes => &[("service", Text, false), ("codes", Hidden, true), NOTE],
        ItemKind::CryptoWallet => &[
            ("wallet", Text, false),
            ("recovery-phrase", Hidden, true),
            ("passphrase", Hidden, false),
            ("address", Text, false),
            NOTE,
        ],
        ItemKind::Document => &[("file", Attachment, true), NOTE],
        ItemKind::Certificate => &[
            ("certificate", Multiline, true),
            ("private-key", Hidden, false),
            ("passphrase", Hidden, false),
            ("expires", Date, false),
            NOTE,
        ],
        ItemKind::EnvFile => &[("contents", Hidden, true), NOTE],
        ItemKind::Custom => &[],
        ItemKind::Unknown(_) => return None,
    })
}
