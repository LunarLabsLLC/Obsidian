use std::io::{BufRead, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use super::protocol::{Request, Response, receive_reply, send};
use crate::error::CliError;
use crate::paths::{Paths, private_dir};

pub fn connect(paths: &Paths) -> Option<UnixStream> {
    private_dir(&paths.runtime).ok()?;
    let stream = UnixStream::connect(paths.socket()).ok()?;
    let peer = rustix::net::sockopt::socket_peercred(&stream).ok()?;
    (peer.uid == rustix::process::getuid()).then_some(stream)
}

pub fn call(mut stream: UnixStream, request: &Request) -> Result<Response, CliError> {
    send(&mut stream, request)?;
    receive_reply(&stream)
}

pub fn spawn(paths: &Paths, password: &str, timeout: u64) -> Result<(), CliError> {
    private_dir(&paths.runtime)?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(["__agent", "--timeout"])
        .arg(timeout.to_string())
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or(CliError::Agent("no stdin".to_owned()))?;
        stdin.write_all(password.as_bytes())?;
        stdin.write_all(b"\n")?;
    }
    let mut line = String::new();
    let stdout = child
        .stdout
        .take()
        .ok_or(CliError::Agent("no stdout".to_owned()))?;
    std::io::BufReader::new(stdout).read_line(&mut line)?;
    match line.trim_end() {
        "ready" => Ok(()),
        failure => {
            let _ = child.wait();
            let reason = failure.strip_prefix("error: ").unwrap_or(failure);
            if reason == CliError::WrongCredentials.to_string() {
                Err(CliError::WrongCredentials)
            } else {
                Err(CliError::Agent(if reason.is_empty() {
                    "the agent stopped before it was ready".to_owned()
                } else {
                    reason.to_owned()
                }))
            }
        }
    }
}
