pub mod clipboard;
pub mod prompt;

use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroize;

#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretJson(pub Value);

impl Deref for SecretJson {
    type Target = Value;

    fn deref(&self) -> &Value {
        &self.0
    }
}

impl DerefMut for SecretJson {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}

impl Drop for SecretJson {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(wipe),
        Value::Object(map) => map.values_mut().for_each(wipe),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn wiping_clears_every_string() {
        let mut value = json!({"password": "hunter2", "fields": [{"value": "otp"}], "count": 2});
        super::wipe(&mut value);
        assert_eq!(
            value,
            json!({"password": "", "fields": [{"value": ""}], "count": 2})
        );
    }
}
