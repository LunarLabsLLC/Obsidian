use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

pub const CLEAR_AFTER_SECONDS: u64 = 30;

#[derive(Clone, Copy)]
enum Tool {
    Wayland,
    X11,
}

impl Tool {
    fn detect() -> Option<Self> {
        let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
        if set("WAYLAND_DISPLAY") {
            Some(Self::Wayland)
        } else if set("DISPLAY") {
            Some(Self::X11)
        } else {
            None
        }
    }

    fn command(self, read: bool, sensitive: bool) -> Command {
        let mut command = match self {
            Self::Wayland if read => Command::new("wl-paste"),
            Self::Wayland => Command::new("wl-copy"),
            Self::X11 => Command::new("xclip"),
        };
        match (self, read) {
            (Self::Wayland, true) => command.arg("--no-newline"),
            (Self::Wayland, false) if sensitive => command.arg("--sensitive"),
            (Self::Wayland, false) => &mut command,
            (Self::X11, true) => command.args(["-selection", "clipboard", "-out"]),
            (Self::X11, false) => command.args(["-selection", "clipboard", "-in"]),
        };
        command.stderr(Stdio::null());
        command
    }

    fn set(self, value: &[u8], sensitive: bool) -> std::io::Result<()> {
        let mut child = self
            .command(false, sensitive)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        child
            .stdin
            .take()
            .ok_or(std::io::ErrorKind::BrokenPipe)?
            .write_all(value)?;
        if child.wait()?.success() {
            Ok(())
        } else {
            Err(std::io::ErrorKind::Other.into())
        }
    }

    fn get(self) -> std::io::Result<Zeroizing<Vec<u8>>> {
        let mut child = self
            .command(true, false)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut value = Zeroizing::new(Vec::new());
        child
            .stdout
            .take()
            .ok_or(std::io::ErrorKind::BrokenPipe)?
            .read_to_end(&mut value)?;
        child.wait()?;
        Ok(value)
    }
}

pub fn copy(value: &str) -> Result<u64, &'static str> {
    let tool = Tool::detect().ok_or("no graphical session, so nothing was copied")?;
    tool.set(value.as_bytes(), true)
        .or_else(|_| tool.set(value.as_bytes(), false))
        .map_err(
            |_| "no clipboard tool found (install wl-clipboard or xclip), so nothing was copied",
        )?;
    let digest = HEXLOWER.encode(&obsidian_crypto::sha256(value.as_bytes()));
    let scheduled = std::env::current_exe().and_then(|exe| {
        let mut child = Command::new(exe)
            .args(["__clear-clipboard", "--after"])
            .arg(CLEAR_AFTER_SECONDS.to_string())
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        child
            .stdin
            .take()
            .ok_or(std::io::ErrorKind::BrokenPipe)?
            .write_all(digest.as_bytes())
    });
    match scheduled {
        Ok(()) => Ok(CLEAR_AFTER_SECONDS),
        Err(_) => {
            let _ = tool.set(b"", false);
            Err("could not schedule clearing the clipboard, so it was cleared now")
        }
    }
}

pub fn clear_later(after: u64) {
    let mut digest = String::new();
    if std::io::stdin().read_to_string(&mut digest).is_err() {
        return;
    }
    std::thread::sleep(std::time::Duration::from_secs(after));
    let Some(tool) = Tool::detect() else {
        return;
    };
    let unchanged = tool
        .get()
        .is_ok_and(|current| HEXLOWER.encode(&obsidian_crypto::sha256(&current)) == digest.trim());
    if unchanged {
        let _ = tool.set(b"", false);
    }
}

#[cfg(test)]
mod tests {
    use super::Tool;

    #[test]
    fn wayland_copies_carry_the_sensitive_hint() {
        let args = |read, sensitive| {
            Tool::Wayland
                .command(read, sensitive)
                .get_args()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(args(false, true), ["--sensitive"]);
        assert!(args(false, false).is_empty());
        assert_eq!(args(true, false), ["--no-newline"]);
    }
}
