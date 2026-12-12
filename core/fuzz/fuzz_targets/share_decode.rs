#![no_main]

use libfuzzer_sys::fuzz_target;
use obsidian_vault::ShareLink;

const LINK: &str = "https://vault.example.org/s/EBESExQVFhcYGRobHB0eHw#QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8";

fuzz_target!(|data: &[u8]| {
    let (_, link) = ShareLink::parse(LINK).unwrap();
    let _ = link.unlock(None).unwrap().open(data);
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok((server, link)) = ShareLink::parse(text)
    {
        assert_eq!(link.url(server).as_str(), text);
    }
});
