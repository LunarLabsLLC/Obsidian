mod codec;
mod error;
mod id;
mod item;
mod text;
mod vault;

pub use error::ModelError;
pub use id::{AttachmentId, ID_LEN, ItemId, VaultId};
pub use item::{
    Field, FieldKind, ITEM_VERSION, Item, ItemKind, MAX_FIELDS, MAX_ITEM_LEN, MAX_LINE_LEN,
    MAX_MULTILINE_LEN, MAX_TEMPLATE_FIELDS, TEMPLATE_VERSION, Template, TemplateField,
    WEBSITE_FIELD, date_of, is_date,
};
pub use text::{
    cleaned_display_text, edited, is_bounded_text, is_valid_display_text, is_valid_text,
};
pub use vault::{MAX_VAULT_UNKNOWN_LEN, UnknownFields, VaultMetadata};
