use std::io::{BufRead, Write};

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
    let mut line = Zeroizing::new(String::new());
    if std::io::stdin().lock().read_line(&mut line)? == 0 {
        return Err(CliError::NoPassword);
    }
    trim_newline(&mut line);
    Ok(line)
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
    let mut line = Zeroizing::new(String::new());
    std::io::BufReader::new(&tty).read_line(&mut line)?;
    drop(guard);
    trim_newline(&mut line);
    Ok(line)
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

fn trim_newline(line: &mut String) {
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
}
