use data_encoding::BASE64URL_NOPAD;
use obsidian_passkey::{ClientData, PasskeyError, Registration, SignIn, UserCheck};
use obsidian_vault::VaultId;
use serde::Deserialize;
use serde_json::json;
use wasm_bindgen::prelude::*;

use crate::platform::js_error;

use super::{Vault, ids, item};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebRequest {
    rp_id: String,
    origin: String,
    #[serde(default)]
    registrable_domain: Option<String>,
    challenge: String,
    #[serde(default)]
    verification_required: bool,
}

impl WebRequest {
    fn client_data<'a>(&'a self, challenge: &'a [u8]) -> ClientData<'a> {
        ClientData::Web {
            challenge,
            origin: &self.origin,
            registrable_domain: self.registrable_domain.as_deref(),
            top_origin: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateRequest {
    #[serde(flatten)]
    web: WebRequest,
    user_handle: String,
    username: String,
    algorithms: Vec<i64>,
    #[serde(default)]
    exclude: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetRequest {
    #[serde(flatten)]
    web: WebRequest,
    credential_id: String,
}

#[wasm_bindgen]
impl Vault {
    #[wasm_bindgen(js_name = registerPasskey)]
    pub fn register_passkey(&mut self, vault: &str, request: &str) -> Result<String, JsError> {
        let vault = VaultId(item::id(vault)?);
        let request: CreateRequest =
            serde_json::from_str(request).map_err(|_| invalid_request())?;
        let challenge = decode(&request.web.challenge)?;
        let user_handle = decode(&request.user_handle)?;
        let exclude = request
            .exclude
            .iter()
            .map(|id| decode(id))
            .collect::<Result<Vec<_>, _>>()?;
        let registration = Registration {
            rp_id: &request.web.rp_id,
            client_data: request.web.client_data(&challenge),
            user_handle: &user_handle,
            username: &request.username,
            algorithms: &request.algorithms,
            exclude: &exclude,
            user: UserCheck::Present,
            verification_required: request.web.verification_required,
        };
        let (id, credential) = self.write(|store| store.register_passkey(vault, &registration))?;
        Ok(json!({
            "itemId": item::hex(&id.0),
            "credentialId": BASE64URL_NOPAD.encode(&credential.credential_id),
            "clientDataJSON": credential.client_data_json,
            "attestationObject": BASE64URL_NOPAD.encode(&credential.attestation_object),
            "authenticatorData": BASE64URL_NOPAD.encode(&credential.authenticator_data),
            "publicKeyDer": BASE64URL_NOPAD.encode(&credential.public_key_der),
        })
        .to_string())
    }

    #[wasm_bindgen(js_name = assertPasskey)]
    pub fn assert_passkey(&self, vault: &str, id: &str, request: &str) -> Result<String, JsError> {
        let (vault, id) = ids(vault, id)?;
        let request: GetRequest = serde_json::from_str(request).map_err(|_| invalid_request())?;
        let challenge = decode(&request.web.challenge)?;
        let allow = [decode(&request.credential_id)?];
        let assertion = self
            .store
            .sign_in_with_passkey(
                vault,
                id,
                &SignIn {
                    rp_id: &request.web.rp_id,
                    client_data: request.web.client_data(&challenge),
                    allow: &allow,
                    user: UserCheck::Present,
                    verification_required: request.web.verification_required,
                },
            )
            .map_err(js_error)?;
        Ok(json!({
            "credentialId": BASE64URL_NOPAD.encode(&assertion.credential_id),
            "clientDataJSON": assertion.client_data_json,
            "authenticatorData": BASE64URL_NOPAD.encode(&assertion.authenticator_data),
            "signature": BASE64URL_NOPAD.encode(&assertion.signature),
            "userHandle": BASE64URL_NOPAD.encode(&assertion.user_handle),
        })
        .to_string())
    }
}

fn invalid_request() -> JsError {
    js_error(PasskeyError::InvalidRequest)
}

fn decode(value: &str) -> Result<Vec<u8>, JsError> {
    BASE64URL_NOPAD
        .decode(value.as_bytes())
        .map_err(|_| invalid_request())
}
