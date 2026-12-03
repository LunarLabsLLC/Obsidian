pub mod client;
pub mod server;
pub mod wire;

use wasm_bindgen::prelude::*;

pub fn fail(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex<const N: usize>(text: &str) -> Result<[u8; N], String> {
    if text.len() != N * 2 {
        return Err("wrong hex length".into());
    }
    let mut bytes = [0u8; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(fail)?;
    }
    Ok(bytes)
}

fn js(error: String) -> JsError {
    JsError::new(&error)
}

#[wasm_bindgen]
pub struct WasmSignup {
    inner: Option<client::Signup>,
    body: Vec<u8>,
}

#[wasm_bindgen]
pub struct WasmSignedUp {
    #[wasm_bindgen(getter_with_clone)]
    pub account: String,
    #[wasm_bindgen(getter_with_clone)]
    pub secret_key: String,
    #[wasm_bindgen(getter_with_clone)]
    pub root_fingerprint: String,
    #[wasm_bindgen(getter_with_clone)]
    pub finish_body: Vec<u8>,
}

#[wasm_bindgen]
impl WasmSignup {
    #[wasm_bindgen(constructor)]
    pub fn new(password: &str, profile: &str) -> Result<WasmSignup, JsError> {
        let (inner, body) = client::Signup::start(password, profile).map_err(js)?;
        Ok(Self {
            inner: Some(inner),
            body,
        })
    }

    pub fn start_body(&self) -> Vec<u8> {
        self.body.clone()
    }

    pub fn finish(&mut self, response: &[u8]) -> Result<WasmSignedUp, JsError> {
        let inner = self
            .inner
            .take()
            .ok_or_else(|| js("already finished".into()))?;
        let done = inner.finish(response).map_err(js)?;
        Ok(WasmSignedUp {
            account: done.account,
            secret_key: done.secret_key,
            root_fingerprint: done.root_fingerprint,
            finish_body: done.finish_body,
        })
    }
}

#[wasm_bindgen]
pub struct WasmLogin {
    inner: Option<client::Login>,
    opener: Option<client::Opener>,
    body: Vec<u8>,
}

#[wasm_bindgen]
impl WasmLogin {
    #[wasm_bindgen(constructor)]
    pub fn new(account: &str, secret_key: &str, password: &str) -> Result<WasmLogin, JsError> {
        let (inner, body) = client::Login::start(account, secret_key, password).map_err(js)?;
        Ok(Self {
            inner: Some(inner),
            opener: None,
            body,
        })
    }

    pub fn start_body(&self) -> Vec<u8> {
        self.body.clone()
    }

    pub fn finish(&mut self, response: &[u8]) -> Result<Vec<u8>, JsError> {
        let inner = self
            .inner
            .take()
            .ok_or_else(|| js("already finished".into()))?;
        let (opener, body) = inner.finish(response).map_err(js)?;
        self.opener = Some(opener);
        Ok(body)
    }

    pub fn open(&self, response: &[u8]) -> Result<String, JsError> {
        self.opener
            .as_ref()
            .ok_or_else(|| js("login not finished".into()))?
            .open(response)
            .map_err(js)
    }
}

#[wasm_bindgen]
pub struct WasmServer(server::MemoryServer);

#[wasm_bindgen]
impl WasmServer {
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmServer {
        Self(server::MemoryServer::new())
    }

    pub fn handle(&mut self, path: &str, body: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0.handle(path, body).map_err(js)
    }
}

impl Default for WasmServer {
    fn default() -> Self {
        Self::new()
    }
}
