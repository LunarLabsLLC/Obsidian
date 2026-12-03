use obsidian_generator::{PassphraseOptions, PasswordOptions};
use wasm_bindgen::prelude::*;

use crate::platform::js_error;

#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password(
    length: usize,
    uppercase: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool,
) -> Result<String, JsError> {
    let options = PasswordOptions {
        length,
        uppercase,
        digits,
        symbols,
        exclude_ambiguous,
        ..PasswordOptions::default()
    };
    Ok(obsidian_generator::password(&options)
        .map_err(js_error)?
        .to_string())
}

#[wasm_bindgen(js_name = generatePassphrase)]
pub fn generate_passphrase(
    words: usize,
    separator: &str,
    capitalize: bool,
    include_digit: bool,
) -> Result<String, JsError> {
    let options = PassphraseOptions {
        words,
        separator: separator.to_owned(),
        capitalize,
        include_digit,
    };
    Ok(obsidian_generator::passphrase(&options)
        .map_err(js_error)?
        .to_string())
}
