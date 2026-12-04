use std::io::{BufRead, Read, Write};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CliError;
use crate::secret::SecretJson;

const MAX_REQUEST_LEN: u64 = 1024 * 1024;
const MAX_REPLY_LEN: u64 = 512 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub struct Request {
    pub argv: Vec<String>,
    pub secrets: Vec<Zeroizing<String>>,
    #[serde(default)]
    pub cwd: Option<std::path::PathBuf>,
}

#[derive(Serialize, Deserialize)]
pub struct Response {
    pub text: Zeroizing<String>,
    pub json: SecretJson,
    pub error: Option<String>,
    pub copy: Option<Zeroizing<String>>,
}

pub fn send<T: Serialize>(mut writer: impl Write, message: &T) -> Result<(), CliError> {
    let mut line = Zeroizing::new(
        serde_json::to_vec(message).map_err(|error| CliError::Agent(error.to_string()))?,
    );
    line.push(b'\n');
    writer.write_all(&line)?;
    writer.flush()?;
    Ok(())
}

pub fn receive<T: for<'de> Deserialize<'de>>(reader: impl Read) -> Result<T, CliError> {
    receive_up_to(reader, MAX_REQUEST_LEN)
}

pub fn receive_reply<T: for<'de> Deserialize<'de>>(reader: impl Read) -> Result<T, CliError> {
    receive_up_to(reader, MAX_REPLY_LEN)
}

fn receive_up_to<T: for<'de> Deserialize<'de>>(
    reader: impl Read,
    limit: u64,
) -> Result<T, CliError> {
    let mut line = Zeroizing::new(Vec::new());
    std::io::BufReader::new(reader.take(limit)).read_until(b'\n', &mut line)?;
    if line.last() != Some(&b'\n') {
        return Err(CliError::Agent("the message ended early".to_owned()));
    }
    serde_json::from_slice(&line).map_err(|error| CliError::Agent(error.to_string()))
}
