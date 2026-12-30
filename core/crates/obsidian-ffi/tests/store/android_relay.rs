use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};

use obsidian_ffi::{SyncMethod, SyncRequest, SyncTransport};

use super::*;

const ADDRESS: &str = "127.0.0.1:7962";
const VAULT: &str = "linked.sqlite";

struct Account {
    directory: TempDir,
    relay: Arc<Relay>,
    transport: Arc<dyn SyncTransport>,
    other: Arc<ObsidianStore>,
    laptop: String,
    recovery_key: String,
}

impl Account {
    fn new() -> Self {
        let directory = TempDir::new();
        let relay = Relay::new();
        let (phone, recovery_key) = linked_store(&directory, &relay, master_protection());
        let pair = |name| paired_store(&directory, &relay, &phone, password_credential(), name);
        let (other, ..) = pair("other.sqlite");
        let (_, _, laptop) = pair("laptop.sqlite");
        phone.sync_now(relay.transport()).unwrap();
        phone.lock();
        drop(phone);
        Self {
            directory,
            transport: relay.transport(),
            relay,
            other,
            laptop,
            recovery_key,
        }
    }

    fn other_synced(&self) -> &ObsidianStore {
        self.other.lock();
        self.other.unlock(password_credential()).unwrap();
        self.other.sync_now(self.relay.transport()).unwrap();
        &self.other
    }

    fn answer(&mut self, command: &str) -> Vec<u8> {
        match command.split_once(' ').unwrap_or((command, "")) {
            ("reset", _) => {
                *self = Self::new();
                return std::fs::read(self.directory.0.join(VAULT)).unwrap();
            }
            ("laptop", _) => return self.laptop.clone().into_bytes(),
            ("recovery-key", _) => return self.recovery_key.clone().into_bytes(),
            ("lose-request", _) => self.relay.fail(Fault::Before, "/v1/epochs"),
            ("lose-reply", _) => self.relay.fail(Fault::After, "/v1/epochs"),
            ("lose-download", _) => self.transport = losing_a_download(&self.relay),
            ("replace-key", _) => {
                self.other_synced()
                    .replace_synced_recovery_key(
                        password_credential(),
                        None,
                        Some(master_password()),
                        self.relay.transport(),
                        None,
                    )
                    .unwrap();
            }
            ("remove", device) => {
                let other = self.other_synced();
                revoke_over(other, device, Some(self.relay.transport())).unwrap();
            }
            _ => panic!("unknown command {command}"),
        }
        Vec::new()
    }
}

fn field(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let Ok(size) = usize::try_from(i32::from_be_bytes(size)) else {
        return Ok(None);
    };
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

fn serve(account: &mut Account, stream: &mut TcpStream) -> io::Result<()> {
    let text = |bytes: Option<Vec<u8>>| bytes.map(|bytes| String::from_utf8(bytes).unwrap());
    let method = text(field(stream)?).unwrap();
    let target = text(field(stream)?).unwrap();
    let proof = text(field(stream)?);
    let body = field(stream)?.unwrap();
    let (status, answer) = match method.as_str() {
        "COMMAND" => (200, account.answer(&target)),
        method => {
            let request = SyncRequest {
                method: match method {
                    "GET" => SyncMethod::Get,
                    "POST" => SyncMethod::Post,
                    _ => panic!("unexpected method {method}"),
                },
                url: target,
                body,
                proof,
                mailbox_read_secret: None,
                ticket: None,
                json: false,
            };
            match account.transport.send(request) {
                Ok(response) => (response.status, response.body),
                Err(_) => (0, Vec::new()),
            }
        }
    };
    stream.write_all(&status.to_be_bytes())?;
    stream.write_all(&u32::try_from(answer.len()).unwrap().to_be_bytes())?;
    stream.write_all(&answer)
}

#[test]
#[ignore = "runs until it is stopped, for scripts/android/linked-devices.sh"]
fn relay_for_the_android_tests() {
    let listener = TcpListener::bind(ADDRESS).unwrap();
    let mut account = Account::new();
    println!("listening on {ADDRESS}");
    for stream in listener.incoming() {
        serve(&mut account, &mut stream.unwrap()).unwrap();
    }
}
