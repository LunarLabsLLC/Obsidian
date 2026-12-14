use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use obsidian_crypto::{CryptoError, KEY_LEN};
use obsidian_model::Field;
use obsidian_sync::attachment::{open_part, part_count, part_from_cbor};
use obsidian_sync::link::{LinkStatus, LinkViewRequest, LinkViewResponse};
use obsidian_sync::{SyncError, SyncErrorBody};
use obsidian_vault::{Attachment, ShareContent, ShareId, VaultError};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

fn share_error(error: VaultError) -> JsError {
    JsError::new(match error {
        VaultError::Crypto(CryptoError::Decrypt) => "refused",
        VaultError::UnsupportedVersion | VaultError::UnsupportedSuite => "unsupported",
        _ => "unreadable",
    })
}

fn response_error(error: SyncError) -> JsError {
    JsError::new(match error {
        SyncError::UnsupportedVersion => "unsupported",
        _ => "unreadable",
    })
}

#[wasm_bindgen(js_name = readShareStatus)]
pub fn read_share_status(bytes: &[u8]) -> Result<String, JsError> {
    let status = LinkStatus::from_cbor(bytes).map_err(response_error)?;
    Ok(json!({
        "passcode": status.passcode,
        "expires": status.expires,
        "remaining": status.view_limit.map(|limit| limit.saturating_sub(status.views)),
        "ended": status.ended,
    })
    .to_string())
}

#[wasm_bindgen(js_name = readShareError)]
pub fn read_share_error(bytes: &[u8]) -> Result<String, JsError> {
    let error = SyncErrorBody::from_cbor(bytes).map_err(response_error)?;
    Ok(json!({"code": error.error.as_str(), "retryAfter": error.retry_after}).to_string())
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

    #[wasm_bindgen(js_name = apiId)]
    pub fn api_id(&self) -> String {
        let ShareId(id) = self.0.id();
        HEXLOWER.encode(&id)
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

    #[wasm_bindgen(js_name = viewRequest)]
    pub fn view_request(&self, view: &[u8]) -> Result<Vec<u8>, JsError> {
        let view: [u8; KEY_LEN] = view.try_into().map_err(|_| JsError::new("unreadable"))?;
        Ok(LinkViewRequest {
            open_token: *self.0.open_token(),
            view,
        }
        .to_cbor())
    }

    #[wasm_bindgen(js_name = openResponse)]
    pub fn open_response(&self, bytes: &[u8]) -> Result<SharedCopy, JsError> {
        let response = LinkViewResponse::from_cbor(bytes).map_err(response_error)?;
        self.open(&response.sealed)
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

    #[wasm_bindgen(js_name = openPart)]
    pub fn open_part(&self, file: &str, index: u32, bytes: &[u8]) -> Result<Vec<u8>, JsError> {
        let sealed = part_from_cbor(bytes).map_err(response_error)?;
        let chunks =
            open_part(self.attachment(file)?, u64::from(index), &sealed).map_err(share_error)?;
        let mut plaintext =
            Vec::with_capacity(chunks.iter().map(|chunk| chunk.as_bytes().len()).sum());
        for chunk in chunks {
            plaintext.extend_from_slice(chunk.as_bytes());
        }
        Ok(plaintext)
    }

    #[wasm_bindgen(js_name = openChunk)]
    pub fn open_chunk(&self, file: &str, index: u32, sealed: &[u8]) -> Result<Vec<u8>, JsError> {
        self.attachment(file)?
            .open_chunk(u64::from(index), sealed)
            .map(|plaintext| plaintext.as_bytes().to_vec())
            .map_err(share_error)
    }
}

impl SharedCopy {
    fn attachment(&self, file: &str) -> Result<&Attachment, JsError> {
        let ShareContent::Item { files, .. } = &self.0 else {
            return Err(JsError::new("unreadable"));
        };
        files
            .iter()
            .find(|candidate| HEXLOWER.encode(&candidate.id().0) == file)
            .ok_or_else(|| JsError::new("unreadable"))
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
        "parts": part_count(file.sealed_len()),
    })
}
