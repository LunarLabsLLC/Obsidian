use obsidian_crypto::{CryptoError, Purpose, SubKey, SymmetricKey};
use obsidian_model::Field;
use zeroize::Zeroizing;

pub struct FieldTagger(SubKey);

impl FieldTagger {
    pub fn new() -> Result<Self, CryptoError> {
        Ok(Self(
            SymmetricKey::generate()?.derive(Purpose::BreachCacheIdentity),
        ))
    }

    pub fn tag(&self, field: &Field) -> Result<[u8; 32], CryptoError> {
        let id = field
            .reference_id()
            .map(|id| id.0)
            .or(field.attachment_id().map(|id| id.0));
        let parts = [
            field.name().as_bytes(),
            field.kind().name().as_bytes(),
            field.as_text().unwrap_or_default().as_bytes(),
            field
                .as_bool()
                .map_or(&[], |flag| if flag { &[1] } else { &[0] }),
            id.as_ref().map_or(&[], |id| id.as_slice()),
            field.section().unwrap_or_default().as_bytes(),
        ];
        let length = parts.iter().map(|part| 8 + part.len()).sum();
        let mut content = Zeroizing::new(Vec::with_capacity(length));
        for part in parts {
            content.extend_from_slice(&(part.len() as u64).to_be_bytes());
            content.extend_from_slice(part);
        }
        self.0.mac(&content)
    }
}
