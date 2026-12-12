use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use obsidian_crypto::CryptoError;
use obsidian_model::Field;
use obsidian_vault::{Attachment, ShareContent, VaultError};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

fn share_error(error: VaultError) -> JsError {
    JsError::new(match error {
        VaultError::Crypto(CryptoError::Decrypt) => "refused",
        VaultError::UnsupportedVersion | VaultError::UnsupportedSuite => "unsupported",
        _ => "unreadable",
    })
}

#[wasm_bindgen]
pub struct ShareLink(obsidian_vault::ShareLink);

#[wasm_bindgen]
impl ShareLink {
    pub fn parse(address: &str) -> Result<ShareLink, JsError> {
        obsidian_vault::ShareLink::parse(address)
            .map(|(_, link)| Self(link))
            .map_err(|_| JsError::new("incomplete"))
    }

    pub fn id(&self) -> String {
        self.0.id().to_string()
    }

    #[wasm_bindgen(js_name = statusToken)]
    pub fn status_token(&self) -> String {
        BASE64URL_NOPAD.encode(self.0.status_token().as_slice())
    }

    pub fn unlock(&self, passcode: Option<String>) -> Result<ShareKey, JsError> {
        self.0
            .unlock(passcode.as_deref())
            .map(ShareKey)
            .map_err(share_error)
    }
}

#[wasm_bindgen]
pub struct ShareKey(obsidian_vault::ShareKey);

#[wasm_bindgen]
impl ShareKey {
    #[wasm_bindgen(js_name = openToken)]
    pub fn open_token(&self) -> String {
        BASE64URL_NOPAD.encode(self.0.open_token().as_slice())
    }

    pub fn open(&self, sealed: &[u8]) -> Result<SharedCopy, JsError> {
        self.0.open(sealed).map(SharedCopy).map_err(share_error)
    }
}

#[wasm_bindgen]
pub struct SharedCopy(ShareContent);

#[wasm_bindgen]
impl SharedCopy {
    pub fn describe(&self) -> String {
        match &self.0 {
            ShareContent::Text { title, text } => {
                json!({"kind": "text", "title": title, "text": text.as_str()})
            }
            ShareContent::Item { item, files } => json!({
                "kind": "item",
                "type": item.kind().name(),
                "title": item.title(),
                "fields": item.fields().iter().map(field).collect::<Vec<_>>(),
                "files": files.iter().map(file).collect::<Vec<_>>(),
            }),
        }
        .to_string()
    }

    #[wasm_bindgen(js_name = openChunk)]
    pub fn open_chunk(&self, file: &str, index: u32, sealed: &[u8]) -> Result<Vec<u8>, JsError> {
        let ShareContent::Item { files, .. } = &self.0 else {
            return Err(JsError::new("unreadable"));
        };
        let wanted = files
            .iter()
            .find(|candidate| HEXLOWER.encode(&candidate.id().0) == file)
            .ok_or_else(|| JsError::new("unreadable"))?;
        wanted
            .open_chunk(u64::from(index), sealed)
            .map(|plaintext| plaintext.as_bytes().to_vec())
            .map_err(share_error)
    }
}

fn field(field: &Field) -> Value {
    json!({
        "name": field.name(),
        "type": field.kind().name(),
        "section": field.section(),
        "concealed": field.kind().is_concealed(),
        "value": field
            .as_text()
            .map(str::to_owned)
            .or_else(|| field.as_bool().map(|value| value.to_string())),
    })
}

fn file(file: &Attachment) -> Value {
    json!({
        "id": HEXLOWER.encode(&file.id().0),
        "name": file.name(),
        "size": file.size(),
        "chunks": file.chunks(),
    })
}
