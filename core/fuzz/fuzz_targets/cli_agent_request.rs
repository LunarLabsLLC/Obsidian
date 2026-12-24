#![no_main]
#![allow(dead_code)]

#[path = "../../../cli/src/args.rs"]
mod args;
#[path = "../../../cli/src/error.rs"]
mod error;
#[path = "../../../cli/src/session/protocol.rs"]
mod protocol;
#[path = "../../../cli/src/secret/json.rs"]
mod secret;

use clap::Parser;
use libfuzzer_sys::fuzz_target;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fuzz_target!(|data: &[u8]| {
    let Ok(request) = protocol::receive::<protocol::Request>(data) else {
        return;
    };
    let mut line = Vec::new();
    protocol::send(&mut line, &request).expect("a decoded request encodes");
    let again: protocol::Request =
        protocol::receive(&line[..]).expect("an encoded request decodes");
    assert_eq!(again.argv, request.argv);
    assert_eq!(again.secrets, request.secrets);
    if let Ok(cli) = args::Cli::try_parse_from(request.argv.iter().map(|word| word.as_str())) {
        let _ = cli.command.asks(true);
    }
});
