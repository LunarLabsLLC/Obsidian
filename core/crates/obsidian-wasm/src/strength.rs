use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn score(candidate: &str) -> u8 {
    obsidian_generator::score(candidate, &[])
}
