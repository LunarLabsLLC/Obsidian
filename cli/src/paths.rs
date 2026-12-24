use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use obsidian_keystore::SecretKeyStore;

use crate::error::CliError;

pub struct Paths {
    pub data: PathBuf,
    pub runtime: PathBuf,
}

impl Paths {
    pub fn from_env() -> Result<Self, CliError> {
        let home = || std::env::var_os("HOME").filter(|home| !home.is_empty());
        let data = match std::env::var_os("XDG_DATA_HOME").filter(|path| !path.is_empty()) {
            Some(path) => PathBuf::from(path),
            None => PathBuf::from(home().ok_or(CliError::NoHome)?).join(".local/share"),
        }
        .join("obsidian");
        let runtime = match std::env::var_os("XDG_RUNTIME_DIR").filter(|path| !path.is_empty()) {
            Some(path) => PathBuf::from(path).join("obsidian"),
            None => data.join("run"),
        };
        Ok(Self { data, runtime })
    }

    pub fn store(&self) -> PathBuf {
        self.data.join("vault.sqlite")
    }

    pub fn secret_key(&self) -> PathBuf {
        self.data.join("secret-key")
    }

    pub fn secret_keys(&self) -> SecretKeyStore {
        SecretKeyStore::platform(&self.data, obsidian_keystore::wanted())
    }

    pub fn staged_dir(&self) -> PathBuf {
        self.data.join("recovery-staged")
    }

    pub fn staged_secret_keys(&self) -> SecretKeyStore {
        SecretKeyStore::platform(&self.staged_dir(), obsidian_keystore::wanted())
    }

    pub fn rotation_dir(&self) -> PathBuf {
        self.data.join("secret-key-rotation")
    }

    pub fn rotating_secret_keys(&self) -> SecretKeyStore {
        SecretKeyStore::platform(&self.rotation_dir(), obsidian_keystore::wanted())
    }

    pub fn socket(&self) -> PathBuf {
        self.runtime.join("agent.sock")
    }

    pub fn ssh_agent_socket(&self) -> PathBuf {
        self.runtime.join("ssh-agent.sock")
    }

    pub fn deletion_operation(&self) -> PathBuf {
        self.data.join("account-deletion-operation.json")
    }
}

pub fn private_dir(path: &Path) -> Result<(), CliError> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let metadata = std::fs::metadata(path)?;
    if metadata.uid() != rustix::process::getuid().as_raw() {
        return Err(CliError::InsecureDirectory(path.to_owned()));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn create_private(path: &Path) -> Result<std::fs::File, CliError> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?)
}

pub fn write_private(path: &Path, contents: &[u8]) -> Result<(), CliError> {
    use std::io::Write;
    let mut file = create_private(path)?;
    if let Err(error) = file.write_all(contents).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(path);
        return Err(error.into());
    }
    Ok(())
}
