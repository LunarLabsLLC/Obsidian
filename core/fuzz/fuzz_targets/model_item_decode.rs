#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_model::{Item, Template};

fuzz_target!(|data: &[u8]| {
    let Some((selector, bytes)) = data.split_first() else {
        return;
    };
    if selector % 2 == 0 {
        if let Ok(item) = Item::from_cbor(bytes) {
            let encoded = item.to_cbor().expect("a decoded item encodes");
            assert_eq!(&encoded[..], bytes);
        }
    } else if let Ok(template) = Template::from_cbor(bytes) {
        assert_eq!(&template.to_cbor()[..], bytes);
    }
});
