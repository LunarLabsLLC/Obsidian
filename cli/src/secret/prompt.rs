use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsFd;

use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};
use zeroize::Zeroizing;

use crate::error::CliError;

struct EchoOff<'a> {
    tty: &'a std::fs::File,
    saved: Termios,
}

impl Drop for EchoOff<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.tty, OptionalActions::Now, &self.saved);
    }
}

pub fn stdin_line() -> Result<Zeroizing<String>, CliError> {
    let stdin = std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    read_line(&stdin)?.ok_or(CliError::NoPassword)
}

pub fn hidden(prompt: &str) -> Result<Zeroizing<String>, CliError> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| CliError::NoTerminal)?;
    let saved = tcgetattr(&tty).map_err(|_| CliError::NoTerminal)?;
    let mut quiet = saved.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    quiet.local_modes.insert(LocalModes::ECHONL);
    tcsetattr(&tty, OptionalActions::Now, &quiet).map_err(|_| CliError::NoTerminal)?;
    let guard = EchoOff { tty: &tty, saved };
    (&tty).write_all(prompt.as_bytes())?;
    let line = read_line(&tty)?;
    drop(guard);
    Ok(line.unwrap_or_default())
}

pub fn visible(prompt: &str) -> Result<Zeroizing<String>, CliError> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| CliError::NoTerminal)?;
    (&tty).write_all(prompt.as_bytes())?;
    Ok(read_line(&tty)?.unwrap_or_default())
}

pub fn secret(prompt: &str, from_stdin: bool) -> Result<Zeroizing<String>, CliError> {
    let value = if from_stdin {
        stdin_line()?
    } else {
        hidden(prompt)?
    };
    if value.is_empty() {
        return Err(CliError::NoPassword);
    }
    Ok(value)
}

fn read_line(mut reader: impl Read) -> Result<Option<Zeroizing<String>>, CliError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(256));
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) if bytes.is_empty() => return Ok(None),
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => {
                if bytes.len() == bytes.capacity() {
                    let mut larger = Zeroizing::new(Vec::with_capacity(bytes.capacity() * 2));
                    larger.extend_from_slice(&bytes);
                    bytes = larger;
                }
                bytes.push(byte[0]);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    byte.fill(0);
    while bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    let text = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|error| {
        drop(Zeroizing::new(error.into_bytes()));
        std::io::Error::from(ErrorKind::InvalidData)
    })?;
    Ok(Some(Zeroizing::new(text)))
}

#[cfg(test)]
mod tests {
    use super::read_line;

    #[test]
    fn a_line_is_read_without_buffering_past_it() {
        let mut input: &[u8] = b"first\r\nsecond\n";
        assert_eq!(read_line(&mut input).unwrap().unwrap().as_str(), "first");
        assert_eq!(input, b"second\n");
        assert_eq!(read_line(&mut input).unwrap().unwrap().as_str(), "second");
        assert!(read_line(&mut input).unwrap().is_none());
    }

    #[test]
    fn a_long_line_is_read_whole() {
        let long = "x".repeat(5000);
        let mut input = long.as_bytes();
        assert_eq!(read_line(&mut input).unwrap().unwrap().as_str(), long);
    }
}
