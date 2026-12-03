use std::sync::Arc;
use std::time::Duration;

use obsidian_vault::{ByteStore, Clock, Monotonic, VaultError};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[derive(Clone)]
    pub type Storage;

    #[wasm_bindgen(method, catch, js_name = load)]
    fn load_bytes(this: &Storage) -> Result<Option<Vec<u8>>, JsValue>;

    #[wasm_bindgen(method, catch, js_name = replace)]
    fn replace_bytes(this: &Storage, bytes: Vec<u8>) -> Result<(), JsValue>;

    #[wasm_bindgen(js_namespace = Date, js_name = now)]
    fn date_now() -> f64;

    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn performance_now() -> f64;
}

impl ByteStore for Storage {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError> {
        self.load_bytes().map_err(|_| VaultError::Storage)
    }

    fn replace(&self, bytes: &[u8]) -> Result<(), VaultError> {
        self.replace_bytes(bytes.to_vec())
            .map_err(|_| VaultError::Storage)
    }
}

struct BrowserClock;

impl Clock for BrowserClock {
    fn unix_millis(&self) -> Option<u64> {
        let now = date_now();
        (now >= 0.0).then_some(now as u64)
    }

    fn monotonic(&self) -> Monotonic {
        Duration::from_micros((performance_now() * 1000.0) as u64)
    }
}

pub(crate) fn clock() -> Arc<dyn Clock> {
    Arc::new(BrowserClock)
}

pub(crate) fn unix_seconds() -> u64 {
    BrowserClock.unix_millis().map_or(0, |millis| millis / 1000)
}

pub(crate) fn js_error(error: impl std::fmt::Display) -> JsError {
    JsError::new(&error.to_string())
}
