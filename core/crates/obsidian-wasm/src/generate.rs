use obsidian_generator::{PassphraseOptions, PasswordOptions};
use wasm_bindgen::prelude::*;

use crate::platform::js_error;

fn password_options(
    length: usize,
    uppercase: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool,
) -> PasswordOptions {
    PasswordOptions {
        length,
        uppercase,
        digits,
        symbols,
        exclude_ambiguous,
        ..PasswordOptions::default()
    }
}

fn passphrase_options(
    words: usize,
    separator: &str,
    capitalize: bool,
    include_digit: bool,
) -> PassphraseOptions {
    PassphraseOptions {
        words,
        separator: separator.to_owned(),
        capitalize,
        include_digit,
    }
}

#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password(
    length: usize,
    uppercase: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool,
) -> Result<String, JsError> {
    let options = password_options(length, uppercase, digits, symbols, exclude_ambiguous);
    Ok(obsidian_generator::password(&options)
        .map_err(js_error)?
        .to_string())
}

#[wasm_bindgen(js_name = passwordEntropy)]
pub fn password_entropy(
    length: usize,
    uppercase: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool,
) -> Result<f64, JsError> {
    password_options(length, uppercase, digits, symbols, exclude_ambiguous)
        .entropy_bits()
        .map_err(js_error)
}

#[wasm_bindgen(js_name = generatePassphrase)]
pub fn generate_passphrase(
    words: usize,
    separator: &str,
    capitalize: bool,
    include_digit: bool,
) -> Result<String, JsError> {
    let options = passphrase_options(words, separator, capitalize, include_digit);
    Ok(obsidian_generator::passphrase(&options)
        .map_err(js_error)?
        .to_string())
}

#[wasm_bindgen(js_name = passphraseEntropy)]
pub fn passphrase_entropy(
    words: usize,
    separator: &str,
    capitalize: bool,
    include_digit: bool,
) -> Result<f64, JsError> {
    passphrase_options(words, separator, capitalize, include_digit)
        .entropy_bits()
        .map_err(js_error)
}
